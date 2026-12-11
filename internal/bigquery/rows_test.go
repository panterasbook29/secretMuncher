package bigquery

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// The C8 output shape: per (email, repo, sha) an array of (actor, day) structs.
const pushSchema = `{"fields":[
 {"name":"email","type":"STRING"},
 {"name":"repo","type":"STRING"},
 {"name":"sha","type":"STRING"},
 {"name":"n","type":"INTEGER"},
 {"name":"distinct","type":"BOOLEAN"},
 {"name":"score","type":"FLOAT"},
 {"name":"seen","type":"TIMESTAMP"},
 {"name":"pushes","type":"RECORD","mode":"REPEATED","fields":[
   {"name":"actor","type":"STRING"},
   {"name":"day","type":"DATE"}]},
 {"name":"meta","type":"STRUCT","fields":[{"name":"size","type":"INT64"},{"name":"tags","type":"STRING","mode":"REPEATED"}]}
]}`

func mustSchema(t testing.TB, s string) Schema {
	t.Helper()
	var sc Schema
	if err := json.Unmarshal([]byte(s), &sc); err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestDecodeRows(t *testing.T) {
	sc := mustSchema(t, pushSchema)
	raw := []json.RawMessage{
		json.RawMessage(`{"f":[{"v":"dev@example.com"},{"v":"octocat/Hello-World"},{"v":"568c1eefa4dc9fd321a20d8f2601ea71265d9e15"},{"v":"-3"},{"v":"true"},{"v":"1.5"},{"v":"1.7253312E9"},
		 {"v":[{"v":{"f":[{"v":"octocat"},{"v":"2025-09-01"}]}},{"v":{"f":[{"v":"hubot"},{"v":null}]}}]},
		 {"v":{"f":[{"v":"21"},{"v":[{"v":"a"},{"v":"b"}]}]}}]}`),
		json.RawMessage(`{"f":[{"v":null},{"v":"r"},{"v":"s"},{"v":null},{"v":"false"},{"v":null},{"v":"1756684800123456"},{"v":[]},{"v":null}]}`),
	}
	rows, err := DecodeRows(sc, raw)
	if err != nil {
		t.Fatal(err)
	}
	r := rows[0]
	if r["n"] != int64(-3) || r["distinct"] != true || r["score"] != 1.5 {
		t.Errorf("scalars = %v %v %v", r["n"], r["distinct"], r["score"])
	}
	if ts := r["seen"].(time.Time); !ts.Equal(time.Unix(1725331200, 0)) || ts.Location() != time.UTC {
		t.Errorf("float timestamp = %v", ts)
	}
	pushes := r["pushes"].([]any)
	if len(pushes) != 2 {
		t.Fatalf("pushes = %v", pushes)
	}
	p0 := pushes[0].(Row)
	if p0["actor"] != "octocat" || !p0["day"].(time.Time).Equal(time.Date(2025, 9, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("push 0 = %v", p0)
	}
	if pushes[1].(Row)["day"] != nil {
		t.Errorf("null date = %v", pushes[1])
	}
	m := r["meta"].(Row)
	if m["size"] != int64(21) || len(m["tags"].([]any)) != 2 {
		t.Errorf("struct = %v", m)
	}
	r = rows[1]
	if r["email"] != nil || r["meta"] != nil || len(r["pushes"].([]any)) != 0 {
		t.Errorf("nulls = %v", r)
	}
	if ts := r["seen"].(time.Time); ts.UnixMicro() != 1756684800123456 {
		t.Errorf("int64 timestamp = %v", ts)
	}
}

func TestDecodeRowsErrors(t *testing.T) {
	sc := mustSchema(t, `{"fields":[{"name":"n","type":"INTEGER"},{"name":"b","type":"BOOL"}]}`)
	for _, bad := range []string{
		`{"f":[{"v":"1"}]}`,
		`{"f":[{"v":"x"},{"v":"true"}]}`,
		`{"f":[{"v":1},{"v":"true"}]}`,
		`{"f":[{"v":"1"},{"v":"yes"}]}`,
		`[1,2]`,
		`{"f":[{"v":"99999999999999999999"},{"v":"true"}]}`,
	} {
		if _, err := DecodeRows(sc, []json.RawMessage{json.RawMessage(bad)}); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, s := range []string{
		`{"fields":[{"name":"x","type":"WIDGET"}]}`,
		`{"fields":[{"name":"x","type":"RECORD"}]}`,
		`{"fields":[{"name":"x","type":"STRING"},{"name":"x","type":"STRING"}]}`,
		`{"fields":[{"name":"","type":"STRING"}]}`,
		`{"fields":[{"name":"x","type":"STRING","mode":"SOMETIMES"}]}`,
	} {
		if _, err := DecodeRows(mustSchema(t, s), nil); err == nil {
			t.Errorf("schema accepted: %s", s)
		}
	}
	// A schema nested past the bound is refused, not recursed into.
	deep := `{"name":"x","type":"STRING"}`
	for i := 0; i < maxDepth+3; i++ {
		deep = `{"name":"x","type":"RECORD","fields":[` + deep + `]}`
	}
	if _, err := DecodeRows(mustSchema(t, `{"fields":[`+deep+`]}`), nil); err == nil {
		t.Error("deep schema accepted")
	}
}

func TestSQLGuards(t *testing.T) {
	for _, ok := range []string{"201501", "202510", "202212"} {
		if lit, err := MonthSuffix(ok); err != nil || lit != "'"+ok+"'" {
			t.Errorf("%s: %q %v", ok, lit, err)
		}
	}
	for _, bad := range []string{"", "2025", "202513", "202500", "201012", "20251a", "202501' OR '1'='1", "202501\n", "２０２５０１", " 202501"} {
		if _, err := MonthSuffix(bad); err == nil {
			t.Errorf("suffix %q accepted", bad)
		}
	}
	if _, err := DaySuffix("20250132"); err == nil {
		t.Error("day 32 accepted")
	}
	if lit, err := DaySuffix("20250131"); err != nil || lit != "'20250131'" {
		t.Errorf("day: %q %v", lit, err)
	}
	if ref, err := TableRef("githubarchive", "month", "*"); err != nil || ref != "`githubarchive.month.*`" {
		t.Errorf("TableRef = %q %v", ref, err)
	}
	for _, bad := range [][3]string{
		{"githubarchive", "month`; DROP", "*"},
		{"githubarchive", "month", "x` UNION"},
		{"git`hub", "month", "*"},
		{"githubarchive", "", "*"},
		{"githubarchive", "month", "a.b"},
	} {
		if _, err := TableRef(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("TableRef%v accepted", bad)
		}
	}
	for d, want := range map[string]bool{"example.com": true, "eng.example.co.uk": true, "Example.com": false, "example.com'--": false, "example": false, "": false, strings.Repeat("a", 250) + ".com": false} {
		if ValidDomain(d) != want {
			t.Errorf("ValidDomain(%q) != %v", d, want)
		}
	}
}

func TestBudgetReserveParallel(t *testing.T) {
	meta := newMeta()
	const cap = 1000 << 20
	b := NewBudget(meta, cap, 500<<20)
	est := Estimate{Bytes: 100 << 20, hash: "h"} // limit 110 MiB: nine fit
	var wg sync.WaitGroup
	var mu sync.Mutex
	var got []*Reservation
	refused := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := b.Reserve(est)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if !errors.Is(err, ErrOverBudget) {
					t.Errorf("err = %v", err)
				}
				refused++
				return
			}
			got = append(got, r)
		}()
	}
	wg.Wait()
	if len(got) != 9 || refused != 7 || meta.max > cap {
		t.Errorf("reserved=%d refused=%d max=%d", len(got), refused, meta.max)
	}
	for i, r := range got {
		var err error
		if i%2 == 0 {
			err = r.Release()
		} else {
			err = r.Settle(100 << 20)
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Release() // a second finish is a no-op
	}
	if meta.get() != 4*(100<<20) {
		t.Errorf("after settle = %d", meta.get())
	}
	if _, err := b.Reserve(Estimate{Bytes: 600 << 20, hash: "h"}); !errors.Is(err, ErrOverBudget) || !strings.Contains(err.Error(), "MUNCHER_BQ_MAX_GB_QUERY") {
		t.Errorf("per-query cap: %v", err)
	}
}

func TestLimitFor(t *testing.T) {
	for _, tc := range []struct{ est, per, want int64 }{
		{0, GiB, minBilled},
		{100 << 20, GiB, 110 << 20},
		{(100 << 20) + 1, GiB, 111 << 20},
		{900 << 20, 950 << 20, 950 << 20},
	} {
		if got := limitFor(tc.est, tc.per); got != tc.want {
			t.Errorf("limitFor(%d,%d) = %d, want %d", tc.est, tc.per, got, tc.want)
		}
	}
}

func TestBudgetFromEnv(t *testing.T) {
	b, err := BudgetFromEnv(newMeta(), env(nil))
	if err != nil || b.Total != 900*GiB || b.PerQuery != 650*GiB {
		t.Errorf("defaults: %+v %v", b, err)
	}
	if _, err := BudgetFromEnv(newMeta(), env(map[string]string{"MUNCHER_BQ_MAX_GB": "lots"})); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("bad value: %v", err)
	}
}
