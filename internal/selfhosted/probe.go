package selfhosted

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// strongRoot is true for R1 markers checked against live or source evidence.
// The UNVERIFIED markers (Bitbucket DC, Gerrit, SonarQube) are hints only: a
// product found by them alone is not reported.
func strongRoot(r Root) bool {
	switch r.Product {
	case ProductJenkins, ProductNexus, ProductArtifactory, ProductGitLab,
		ProductGogs, ProductForgejo, ProductGitea:
		return true
	}
	return false
}

// Identify runs R1 and the planned steps against one host (`host` or
// `host:port`) through the safe client and returns what it proved. The error
// is set when the probe stopped early (refused, rate limited, over budget). The
// service is filled as far as the probe got, so the caller can write both the
// entity and the gap.
func Identify(ctx context.Context, c *Client, host string, hints []Product) (Service, error) {
	origin, err := url.Parse("https://" + host)
	if err != nil || origin.Hostname() == "" || origin.Path != "" || origin.User != nil {
		return Service{}, fmt.Errorf("identify: bad host")
	}
	return identify(ctx, c, origin, hints)
}

// identify probes one origin. It is split from Identify so tests can probe a
// plain-HTTP loopback server through the same steps.
func identify(ctx context.Context, c *Client, origin *url.URL, hints []Product) (Service, error) {
	svc := Service{Origin: Origin(origin), State: StateUnknown, Data: map[string]string{}}
	r1, origin, err := rootRequest(ctx, c, origin)
	if err != nil {
		if st, ok := StateOf(err); ok {
			svc.State = st
			addTLSData(svc.Data, err)
			return svc, nil
		}
		return svc, err
	}
	svc.Origin = Origin(origin)
	root := ExamineRoot(r1.Status, r1.Header, r1.Body)
	svc.Evidence = append(svc.Evidence, LogURL(mustParse(r1.URL)))
	recordRoot(svc.Data, root)
	if root.State == StateBlocked || LooksBlocked(root, r1.Header) {
		svc.State = StateBlocked
		c.StopHost(origin.Hostname(), fmt.Errorf("%w: blocked by a WAF or block page", ErrHostStopped))
		return svc, nil
	}
	var done []Done
	for {
		step, ok := NextStep(root, hints, done)
		if !ok {
			break
		}
		u := origin.String() + step.Path
		resp, err := c.Do(ctx, Request{URL: u, Accept: step.Accept})
		if err != nil {
			fillService(&svc, root, done)
			return svc, err
		}
		res := step.Read(resp.Status, resp.Header, resp.Body)
		if res.OK || res.State != StateUnknown {
			svc.Evidence = append(svc.Evidence, LogURL(mustParse(resp.URL)))
		}
		done = append(done, Done{Step: step, Result: res})
	}
	fillService(&svc, root, done)
	return svc, nil
}

// rootRequest sends R1 over https, and over http only when 443 did not answer
// at all. A certificate error is a state, never a reason to fall back.
func rootRequest(ctx context.Context, c *Client, origin *url.URL) (*fetch.Response, *url.URL, error) {
	req := Request{URL: origin.String() + "/", Accept: "text/html, application/json;q=0.9", MaxBytes: RootCap}
	r, err := c.Do(ctx, req)
	if err == nil || !IsDialError(err) || origin.Port() != "" || origin.Scheme != "https" {
		return r, origin, err
	}
	plain := *origin
	plain.Scheme = "http"
	req.URL = plain.String() + "/"
	r, err2 := c.Do(ctx, req)
	if err2 != nil {
		return nil, origin, errors.Join(err, err2)
	}
	return r, &plain, nil
}

func fillService(svc *Service, root Root, done []Done) {
	p, ok := confirmed(done)
	switch {
	case ok:
		svc.Product = p
		if root.Product == ProductForgejo && p == ProductGitea {
			svc.Product = ProductForgejo // the sign-in answer is shared by both
		}
	case root.Matched && strongRoot(root):
		svc.Product = root.Product
	case root.Matched && root.Product != ProductNone:
		svc.Data["hint"] = string(root.Product) + " (unconfirmed marker)"
	}
	svc.Version = root.Version
	for _, d := range done {
		if d.Result.OK && d.Result.Version != "" {
			svc.Version = d.Result.Version
		}
		if d.Result.Edition != "" {
			svc.Data["edition"] = d.Result.Edition
		}
	}
	svc.State = StateUnknown
	if svc.Product != ProductNone && root.State != "" {
		svc.State = root.State
	}
	for _, d := range done {
		if svc.Product != ProductNone && d.Result.State != "" && d.Result.State != StateUnknown {
			svc.State = d.Result.State
		}
	}
}

func recordRoot(d map[string]string, r Root) {
	d["status"] = strconv.Itoa(r.Status)
	if r.Title != "" {
		d["title"] = r.Title
	}
	if r.Server != "" {
		d["server"] = r.Server
	}
	if r.Location != "" {
		if u, err := url.Parse(r.Location); err == nil {
			d["location"] = LogURL(u)
		}
	}
}

func addTLSData(d map[string]string, err error) {
	var te *TLSError
	if errors.As(err, &te) {
		d["cert_subject"] = te.Subject
		d["cert_issuer"] = te.Issuer
		d["cert_sans"] = strings.Join(te.SANs, ",")
	}
}

func mustParse(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return &url.URL{}
	}
	return u
}
