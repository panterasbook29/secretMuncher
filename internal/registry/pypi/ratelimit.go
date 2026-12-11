package pypi

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// maxXMLRPCWait caps one pause. PyPI's XML-RPC windows are 1 s and 60 s.
const maxXMLRPCWait = 2 * time.Minute

// waitTurn sleeps until the last answer's rate-limit window has room.
func (c *Client) waitTurn(ctx context.Context) error {
	c.mu.Lock()
	d := time.Until(c.notBefore)
	sleep := c.sleep
	c.mu.Unlock()
	if d <= 0 {
		return nil
	}
	if sleep == nil {
		sleep = sleepCtx
	}
	return sleep(ctx, d)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// noteLimit records when the next call may go, from the IETF draft header
// PyPI sends on XML-RPC answers:
// `"xmlrpc.client-0";r=4;t=0, "xmlrpc.client-1";r=49;t=59`.
func (c *Client) noteLimit(h string) {
	d := exhaustedWait(h)
	if d <= 0 {
		return
	}
	c.mu.Lock()
	if t := time.Now().Add(d); t.After(c.notBefore) {
		c.notBefore = t
	}
	c.mu.Unlock()
}

// exhaustedWait returns the longest reset time t among policies whose
// remaining count r is 0, capped at maxXMLRPCWait.
// It stays separate from fetch.ParseRateLimit: this header carries one member
// per XML-RPC policy and only the exhausted ones matter here.
func exhaustedWait(h string) time.Duration {
	var wait time.Duration
	for _, item := range strings.Split(h, ",") {
		r, t := -1, -1
		for _, p := range strings.Split(item, ";")[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if !ok {
				continue
			}
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 0 {
				continue
			}
			switch strings.TrimSpace(k) {
			case "r":
				r = n
			case "t":
				t = n
			}
		}
		if r == 0 && t > 0 {
			wait = max(wait, time.Duration(min(t, int(maxXMLRPCWait/time.Second)))*time.Second)
		}
	}
	return wait
}
