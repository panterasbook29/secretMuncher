package selfhosted

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/panterasbook29/secretMuncher/internal/fetch"
)

// Policy is the rules of engagement for self-hosted requests. The caller builds
// it from roe.json and the run's in-scope domains.
type Policy interface {
	// AllowsHost reports whether the host (no port, lower case) may be contacted.
	AllowsHost(host string) bool
	// AllowsIP reports whether ip lies in a netblock the RoE lists explicitly.
	// It must return false for addresses the RoE does not list: public
	// addresses need no listing, and a policy that answers true for everything
	// would open loopback, private ranges and cloud metadata. NewClient refuses
	// a policy that allows the unspecified address, which catches that mistake.
	AllowsIP(ip netip.Addr) bool
	// ExtraPorts are ports beyond 80 and 443 that the RoE lists.
	ExtraPorts() []int
	// InsecureTLS reports whether certificate checks are off for this host.
	InsecureTLS(host string) bool
}

// Resolver is the DNS lookup the client uses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Counter is the run-wide request counter kept in the meta table, so a rerun
// continues the count. store.AddMetaInt satisfies it.
type Counter interface {
	AddMetaInt(key string, delta int64) (int64, error)
}

// MetaKeyRequests is the meta counter key for the run-wide request budget.
const MetaKeyRequests = "selfhosted_requests"

// Options are the caps and hooks of a Client. Zero values take the defaults of
// selfhosted/SPEC.md section 13.
type Options struct {
	MaxBody       int64         // response cap on decoded bytes (8 MiB)
	Timeout       time.Duration // whole request, body included (30 s)
	DialTimeout   time.Duration // 5 s
	TLSTimeout    time.Duration // 5 s
	HeaderTimeout time.Duration // 10 s
	MinInterval   time.Duration // spacing per host (500 ms)
	MaxPerHost    int           // hard cap per host (300, the largest product cap)
	MaxRequests   int64         // run-wide cap (2000)
	HostWallClock time.Duration // per-host wall clock from its first request (10 min)
	Counter       Counter       // optional: persists the run-wide count
	LogPath       string        // request log, one JSON line per request sent
	Resolver      Resolver      // default net.DefaultResolver
	RootCAs       *x509.CertPool
	Now           func() time.Time
	UserAgent     string // default fetch.DefaultUA
}

func (o *Options) defaults() {
	if o.MaxBody <= 0 {
		o.MaxBody = 8 << 20
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = 5 * time.Second
	}
	if o.TLSTimeout <= 0 {
		o.TLSTimeout = 5 * time.Second
	}
	if o.HeaderTimeout <= 0 {
		o.HeaderTimeout = 10 * time.Second
	}
	if o.MinInterval == 0 {
		o.MinInterval = 500 * time.Millisecond
	}
	if o.MaxPerHost <= 0 {
		o.MaxPerHost = 300
	}
	if o.MaxRequests <= 0 {
		o.MaxRequests = 2000
	}
	if o.HostWallClock <= 0 {
		o.HostWallClock = 10 * time.Minute
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.UserAgent == "" {
		o.UserAgent = fetch.DefaultUA
	}
}

// hostState is everything the client knows about one host.
type hostState struct {
	sem        chan struct{} // one request at a time per host
	pinned     []netip.Addr  // resolved once, then reused
	resolved   bool
	resolveErr error
	sent       int
	limit      int
	first      time.Time
	next       time.Time // earliest time of the next request
	stopped    error
}

// Client is the safe transport. It is safe for concurrent use.
type Client struct {
	opt      Options
	policy   Policy
	ports    map[string]bool
	secure   *http.Client
	insecure *http.Client
	log      *requestLog

	mu    sync.Mutex
	hosts map[string]*hostState
	runN  int64
}

// NewClient builds the safe transport. The request log is opened (append) when
// LogPath is set. Close the client to close the log.
func NewClient(p Policy, opt Options) (*Client, error) {
	if p == nil {
		return nil, errors.New("selfhosted: nil policy")
	}
	if p.AllowsIP(netip.IPv4Unspecified()) || p.AllowsIP(netip.IPv6Unspecified()) {
		return nil, ErrPermissivePolicy
	}
	opt.defaults()
	c := &Client{opt: opt, policy: p, hosts: map[string]*hostState{}, ports: map[string]bool{"80": true, "443": true}}
	for _, port := range p.ExtraPorts() {
		if port > 0 && port < 65536 {
			c.ports[strconv.Itoa(port)] = true
		}
	}
	c.secure = c.httpClient(false)
	c.insecure = c.httpClient(true)
	if opt.LogPath != "" {
		l, err := openRequestLog(opt.LogPath)
		if err != nil {
			return nil, err
		}
		c.log = l
	}
	return c, nil
}

// Close drops idle connections and closes the request log.
func (c *Client) Close() error {
	c.secure.CloseIdleConnections()
	c.insecure.CloseIdleConnections()
	if c.log == nil {
		return nil
	}
	return c.log.close()
}

func (c *Client) httpClient(insecure bool) *http.Client {
	tr := &http.Transport{
		// Never a proxy from the environment: the request must leave from this
		// host to the pinned address, and a proxy would resolve the name again.
		Proxy:                 nil,
		DialContext:           c.dialPinned,
		TLSHandshakeTimeout:   c.opt.TLSTimeout,
		ResponseHeaderTimeout: c.opt.HeaderTimeout,
		// Headers are not covered by the body cap, so they get their own.
		MaxResponseHeaderBytes: 256 << 10,
		MaxIdleConnsPerHost:    1,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            c.opt.RootCAs,
			InsecureSkipVerify: insecure, //nolint:gosec // only when the RoE names the host
		},
	}
	return &http.Client{
		Transport: tr,
		Jar:       nil, // cookies are never kept or sent
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// A redirect is data. The caller reads Location and decides.
			return http.ErrUseLastResponse
		},
	}
}

// dialPinned connects to the address resolved and checked before the request.
// It never resolves a name itself, so a second DNS answer (rebinding) can not
// change where the connection goes.
func (c *Client) dialPinned(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	c.mu.Lock()
	hs := c.hosts[hostKey(host)]
	var ips []netip.Addr
	if hs != nil && hs.resolved && hs.resolveErr == nil {
		ips = slices.Clone(hs.pinned)
	}
	c.mu.Unlock()
	if len(ips) == 0 {
		return nil, fmt.Errorf("dial %s: no pinned address: %w", host, ErrAddrNotAllowed)
	}
	if !c.ports[port] {
		return nil, fmt.Errorf("dial %s: %w", host, ErrPortNotAllowed)
	}
	d := net.Dialer{Timeout: c.opt.DialTimeout}
	var last error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// Request is one self-hosted request.
type Request struct {
	Method   string // GET (default) or HEAD
	URL      string
	Accept   string        // default "application/json, text/html;q=0.9"
	MaxBytes int64         // default Options.MaxBody
	Timeout  time.Duration // default Options.Timeout
}

const defaultAccept = "application/json, text/html;q=0.9"

// Get satisfies the forge packages' Getter interface. Only an Accept header may
// be passed. Anything else, above all a credential, is refused.
func (c *Client) Get(ctx context.Context, rawURL string, headers map[string]string) (*fetch.Response, error) {
	req := Request{URL: rawURL}
	for k, v := range headers {
		if !strings.EqualFold(k, "Accept") {
			return nil, fmt.Errorf("%w: %s", ErrHeaderNotAllow, http.CanonicalHeaderKey(k))
		}
		req.Accept = v
	}
	return c.Do(ctx, req)
}

// Do sends one request under every rule of the package. A response with any
// status is returned with a nil error. Errors are network errors, refusals and
// *TLSError. No error message holds a query string or userinfo.
func (c *Client) Do(ctx context.Context, r Request) (*fetch.Response, error) {
	u, err := c.checkRequest(&r)
	if err != nil {
		return nil, err
	}
	host := hostKey(u.Hostname())
	hs, release, err := c.acquire(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", LogURL(u), err)
	}
	defer release()
	if err := c.resolve(ctx, host, hs); err != nil {
		return nil, fmt.Errorf("%s: %w", LogURL(u), err)
	}
	if err := c.reserve(host, hs); err != nil {
		return nil, fmt.Errorf("%s: %w", LogURL(u), err)
	}
	resp, err := c.send(ctx, u, r)
	c.noteResponse(hs, resp)
	c.noteTLSError(hs, err)
	return resp, err
}

// hostKey is the one spelling of a host for the policy and the per-host state:
// lower case, no trailing dot. Without it `host.` and `host` would each get
// their own request cap, spacing and one-at-a-time slot.
func hostKey(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// noteTLSError stops the host after a certificate that did not verify (SPEC 13
// rule 8: record tls_error and stop). Later requests get the same *TLSError, so
// StateOf still maps them, and no further handshake is attempted.
func (c *Client) noteTLSError(hs *hostState, err error) {
	var te *TLSError
	if !errors.As(err, &te) {
		return
	}
	c.mu.Lock()
	if hs.stopped == nil {
		hs.stopped = te
	}
	c.mu.Unlock()
}

// checkRequest applies every rule that needs no network: method, scheme,
// userinfo, host policy and port.
func (c *Client) checkRequest(r *Request) (*url.URL, error) {
	if r.Method == "" {
		r.Method = http.MethodGet
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, ErrMethod
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, errors.New("selfhosted: URL does not parse")
	}
	if u.User != nil {
		return nil, ErrUserinfo
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, ErrSchemeNotAllow
	}
	host := hostKey(u.Hostname())
	if host == "" || !c.policy.AllowsHost(host) {
		return nil, fmt.Errorf("%s: %w", LogURL(u), ErrHostNotAllowed)
	}
	if !c.ports[effectivePort(u)] {
		return nil, fmt.Errorf("%s: %w", LogURL(u), ErrPortNotAllowed)
	}
	u.Fragment = ""
	return u, nil
}

func (c *Client) host(host string) *hostState {
	c.mu.Lock()
	defer c.mu.Unlock()
	hs := c.hosts[host]
	if hs == nil {
		hs = &hostState{sem: make(chan struct{}, 1), limit: c.opt.MaxPerHost}
		c.hosts[host] = hs
	}
	return hs
}

// acquire takes the per-host slot and waits for the minimum interval.
func (c *Client) acquire(ctx context.Context, host string) (*hostState, func(), error) {
	hs := c.host(host)
	select {
	case hs.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	release := func() { <-hs.sem }
	c.mu.Lock()
	stopped := hs.stopped
	wait := hs.next.Sub(c.opt.Now())
	c.mu.Unlock()
	if stopped != nil {
		release()
		return nil, nil, stopped
	}
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			release()
			return nil, nil, ctx.Err()
		case <-t.C:
		}
	}
	return hs, release, nil
}

// resolve looks the host up once per client and pins the answer. If any address
// in the answer is refused, the whole host is refused: a name with one private
// address is either internal or hostile.
func (c *Client) resolve(ctx context.Context, host string, hs *hostState) error {
	c.mu.Lock()
	done, err := hs.resolved, hs.resolveErr
	c.mu.Unlock()
	if done {
		return err
	}
	ips, err := c.lookup(ctx, host)
	if err == nil {
		ips, err = c.checkAddrs(ips)
	}
	c.mu.Lock()
	hs.resolved, hs.resolveErr, hs.pinned = true, err, ips
	c.mu.Unlock()
	return err
}

func (c *Client) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{ip}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.opt.DialTimeout)
	defer cancel()
	ips, err := c.opt.Resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}
	if len(ips) == 0 {
		return nil, errors.New("resolve: no addresses")
	}
	return ips, nil
}

func (c *Client) checkAddrs(ips []netip.Addr) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		dial, ok := addrAllowed(ip, c.policy)
		if !ok {
			return nil, fmt.Errorf("%w (%s)", ErrAddrNotAllowed, ip)
		}
		out = append(out, dial)
	}
	return out, nil
}

// reserve counts the request against the per-host, wall-clock and run caps
// before anything is sent.
func (c *Client) reserve(host string, hs *hostState) error {
	now := c.opt.Now()
	c.mu.Lock()
	if hs.first.IsZero() {
		hs.first = now
	}
	if now.Sub(hs.first) > c.opt.HostWallClock {
		c.mu.Unlock()
		return ErrHostWallClock
	}
	if hs.sent >= hs.limit {
		c.mu.Unlock()
		return ErrHostBudget
	}
	if c.runN >= c.opt.MaxRequests {
		c.mu.Unlock()
		return ErrRunBudget
	}
	c.runN++
	hs.sent++
	hs.next = now.Add(c.opt.MinInterval)
	c.mu.Unlock()
	if c.opt.Counter != nil {
		total, err := c.opt.Counter.AddMetaInt(MetaKeyRequests, 1)
		if err != nil {
			return fmt.Errorf("request counter: %w", err)
		}
		if total > c.opt.MaxRequests {
			return ErrRunBudget
		}
	}
	return nil
}

// LimitHost lowers the request cap of a host once its product is known
// (selfhosted/SPEC.md section 12). It never raises the client-wide cap.
func (c *Client) LimitHost(host string, n int) {
	hs := c.host(hostKey(host))
	c.mu.Lock()
	if n < hs.limit {
		hs.limit = n
	}
	c.mu.Unlock()
}

// StopHost refuses every later request to the host, for example after a WAF
// block page. The reason is returned to later callers.
func (c *Client) StopHost(host string, reason error) {
	hs := c.host(hostKey(host))
	c.mu.Lock()
	if hs.stopped == nil {
		hs.stopped = reason
	}
	c.mu.Unlock()
}

// Sent is the number of requests sent to a host so far.
func (c *Client) Sent(host string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if hs := c.hosts[hostKey(host)]; hs != nil {
		return hs.sent
	}
	return 0
}

// noteResponse stops the host after a 429 or any Retry-After. The spec says
// never to sleep and loop on a customer host.
func (c *Client) noteResponse(hs *hostState, r *fetch.Response) {
	if r == nil {
		return
	}
	if r.Status == http.StatusTooManyRequests || r.Header.Get("Retry-After") != "" {
		c.mu.Lock()
		if hs.stopped == nil {
			hs.stopped = ErrRateLimited
		}
		c.mu.Unlock()
	}
}

func (c *Client) send(ctx context.Context, u *url.URL, r Request) (*fetch.Response, error) {
	timeout, maxBytes := r.Timeout, r.MaxBytes
	if timeout <= 0 {
		timeout = c.opt.Timeout
	}
	if maxBytes <= 0 {
		maxBytes = c.opt.MaxBody
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("%s: build request: %w", LogURL(u), err)
	}
	accept := r.Accept
	if accept == "" {
		accept = defaultAccept
	}
	// The header set is built here and nowhere else: no Authorization, no
	// Cookie, no token header can reach a company host.
	req.Header = http.Header{"User-Agent": {c.opt.UserAgent}, "Accept": {accept}}
	hc := c.secure
	if c.policy.InsecureTLS(hostKey(u.Hostname())) {
		hc = c.insecure
	}
	start := c.opt.Now()
	resp, err := hc.Do(req)
	if err != nil {
		err = c.wrapErr(u, err)
		return nil, c.logLine(start, r.Method, u, 0, 0, err)
	}
	defer resp.Body.Close()
	// The transport decodes gzip it asked for, so the cap below applies to
	// decoded bytes and a gzip bomb stops at maxBytes.
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	truncated := int64(len(body)) > maxBytes
	if truncated {
		body = body[:maxBytes]
	}
	out := &fetch.Response{URL: u.String(), Status: resp.StatusCode, Header: resp.Header, Body: body, Truncated: truncated}
	if rerr != nil {
		// A body that stalls until the deadline is cut, not waited for.
		rerr = c.wrapErr(u, rerr)
		out.Truncated = true
		return out, c.logLine(start, r.Method, u, resp.StatusCode, len(body), rerr)
	}
	return out, c.logLine(start, r.Method, u, resp.StatusCode, len(body), nil)
}

// logLine writes the request to the log. A log that can not be written stops
// the client from claiming success: the operator must be able to show every
// request that was sent.
func (c *Client) logLine(start time.Time, method string, u *url.URL, status, n int, reqErr error) error {
	if c.log != nil {
		if err := c.log.write(start, method, LogURL(u), status, n, reqErr); err != nil {
			if reqErr != nil {
				return errors.Join(reqErr, err)
			}
			return err
		}
	}
	return reqErr
}

// TLSError is a certificate that did not verify. It is a state (tls_error) and
// evidence, never something to retry without verification.
type TLSError struct {
	Host    string
	Subject string
	Issuer  string
	SANs    []string
	Err     error
}

func (e *TLSError) Error() string {
	return fmt.Sprintf("tls: certificate for %s did not verify (subject %q, issuer %q)", e.Host, e.Subject, e.Issuer)
}

func (e *TLSError) Unwrap() error { return e.Err }

// wrapErr rewrites transport errors so they carry the log form of the URL and
// turns certificate failures into *TLSError.
func (c *Client) wrapErr(u *url.URL, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var cv *tls.CertificateVerificationError
	if errors.As(err, &cv) {
		te := &TLSError{Host: u.Hostname(), Err: cv.Err}
		if len(cv.UnverifiedCertificates) > 0 {
			leaf := cv.UnverifiedCertificates[0]
			te.Subject = leaf.Subject.String()
			te.Issuer = leaf.Issuer.String()
			te.SANs = append(te.SANs, leaf.DNSNames...)
			for _, ip := range leaf.IPAddresses {
				te.SANs = append(te.SANs, ip.String())
			}
		}
		return te
	}
	return fmt.Errorf("%s: %w", LogURL(u), err)
}

// StateOf maps a transport error to the service state it proves, if any.
func StateOf(err error) (State, bool) {
	var te *TLSError
	if errors.As(err, &te) {
		return StateTLSError, true
	}
	return "", false
}

// IsDialError reports whether the request failed before any HTTP exchange, the
// one case where the http:// fallback of R1 is allowed.
func IsDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}
