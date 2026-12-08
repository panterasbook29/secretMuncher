package collectors

import (
	"context"
	"fmt"
	"sort"

	"github.com/panterasbook29/secretMuncher/internal/engine"
	"github.com/panterasbook29/secretMuncher/internal/store"
)

// Features written by ResolveIdentities. They are excluded when computing the
// base score that gets propagated, so the two sides never feed each other.
const (
	featLinkedEmployee = "same_person_as_employee"   // on the account
	featLinkedAccount  = "same_person_as_affiliated" // on the person
)

const resolveCollector = "resolve_identities"

// Pair is a scored person/account identity hypothesis.
type Pair struct {
	Person, Account int64
	Points          float64
	Features        []string
}

// Pairs scores every person/account pair that has identity evidence.
func Pairs(s *store.Store) ([]Pair, error) {
	ms, err := s.Matches(0, 0)
	if err != nil {
		return nil, err
	}
	type k struct{ p, a int64 }
	groups := map[k][]store.Match{}
	for _, m := range ms {
		groups[k{m.PersonID, m.AccountID}] = append(groups[k{m.PersonID, m.AccountID}], m)
	}
	out := make([]Pair, 0, len(groups))
	for key, g := range groups {
		pts, fs := PairScore(g)
		out = append(out, Pair{key.p, key.a, pts, fs})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Points != out[j].Points {
			return out[i].Points > out[j].Points
		}
		if out[i].Person != out[j].Person {
			return out[i].Person < out[j].Person
		}
		return out[i].Account < out[j].Account
	})
	return out, nil
}

// baseScore is an entity's score without the propagated identity features.
func baseScore(s *store.Store, id int64) float64 {
	ev, err := s.Evidence(id)
	if err != nil {
		return 0
	}
	best := map[string]float64{}
	for _, e := range ev {
		if e.Feature == featLinkedEmployee || e.Feature == featLinkedAccount {
			continue
		}
		if v, ok := best[e.Feature]; !ok || e.Points > v {
			best[e.Feature] = e.Points
		}
	}
	t := 0.0
	for _, v := range best {
		t += v
	}
	return t
}

// ResolveIdentities is a finalizer. It scores every person/account pair and
// links confirmed pairs (same_as) and probable pairs (maybe_same_as). An account
// claimed by two people at confirmed level goes to the stronger pair only and is
// recorded as a gap. Across a confirmed pair, each side's own score is copied to
// the other (capped at confirmed), so an employee's account becomes eligible for
// code collection and an affiliated account's owner becomes a known person.
func ResolveIdentities(_ context.Context, env *engine.Env) (int, error) {
	s := env.Store
	changed := 0
	if v, _ := s.Meta(identityPassMeta); v == "" {
		if err := s.SetMeta(identityPassMeta, "1"); err != nil {
			return 0, err
		}
		changed++ // lets the fallback lookups (name search) get scheduled
	}
	pairs, err := Pairs(s)
	if err != nil {
		return 0, err
	}
	claimed := map[int64]Pair{} // account -> winning confirmed pair
	for _, p := range pairs {
		rel := ""
		switch {
		case p.Points >= engine.Confirmed:
			if w, taken := claimed[p.Account]; taken {
				rel = "maybe_same_as"
				if already, _ := s.Sources(p.Account, "maybe_same_as"); !contains(already, p.Person) {
					a, _ := s.Entity(p.Account)
					winner, _ := s.Entity(w.Person)
					loser, _ := s.Entity(p.Person)
					_ = s.AddGap(resolveCollector, "account:"+a.Platform+":"+a.Key,
						fmt.Sprintf("matched to several people at confirmed level: kept %q (%g), demoted %q (%g) to maybe_same_as", winner.Label, w.Points, loser.Label, p.Points))
				}
			} else {
				claimed[p.Account] = p
				rel = "same_as"
			}
		case p.Points >= engine.Probable:
			rel = "maybe_same_as"
		}
		for _, r := range []string{"same_as", "maybe_same_as"} {
			c, err := s.SetEdge(p.Person, p.Account, r, r == rel)
			if err != nil {
				return changed, err
			}
			if c {
				changed++
				if r == "same_as" && rel != "same_as" {
					if err := dropDerived(s, p.Person, p.Account); err != nil {
						return changed, err
					}
				}
			}
		}
	}
	// Propagate across confirmed pairs: compute the wanted rows, then diff them
	// against what is stored so demoted pairs lose their propagated points.
	type key struct {
		id             int64
		feature, value string
	}
	want := map[key]float64{}
	for _, p := range claimed {
		person, err := s.Entity(p.Person)
		if err != nil {
			return changed, err
		}
		acct, err := s.Entity(p.Account)
		if err != nil {
			return changed, err
		}
		if v := min(baseScore(s, p.Person), engine.Confirmed); v > 0 {
			want[key{p.Account, featLinkedEmployee, person.Key}] = v
		}
		if v := min(baseScore(s, p.Account), engine.Confirmed); v > 0 {
			want[key{p.Person, featLinkedAccount, acct.Platform + ":" + acct.Key}] = v
		}
	}
	have, err := s.EvidenceByCollector(resolveCollector)
	if err != nil {
		return changed, err
	}
	for _, e := range have {
		k := key{e.EntityID, e.Feature, e.Value}
		v, ok := want[k]
		switch {
		case !ok:
			if err := s.DeleteEvidence(e.ID); err != nil {
				return changed, err
			}
			changed++
		case v == e.Points:
			delete(want, k)
		}
	}
	for k, v := range want {
		if err := s.AddEvidence(store.Evidence{EntityID: k.id, Collector: resolveCollector, Feature: k.feature, Value: k.value, Points: v}); err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}

func contains(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// dropDerived undoes work that assumed a same_as link which has just been
// removed. Forge matches are only made from confirmed GitHub links, so the
// person's forge matches are dropped and recomputed from the links that remain;
// the demoted account's forge job also reruns for its new owner.
func dropDerived(s *store.Store, person, account int64) error {
	name := OtherForges{}.Name()
	if err := s.DeleteMatchesBy(person, name); err != nil {
		return err
	}
	ids, err := s.Neighbors(person, "same_as")
	if err != nil {
		return err
	}
	for _, id := range append(ids, account) {
		if err := s.ResetJobs(id, name); err != nil {
			return err
		}
	}
	return nil
}
