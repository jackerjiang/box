package main

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Auth-failure rate limiting (mcp7).
//
// Before mcp7 every failed request (bad token, source outside the
// CIDR allowlist, Origin header) wrote one audit line and nothing
// slowed a client down: a device inside the tailnet could spray
// requests and grow mcp-audit.log without bound. Now failures are
// counted per source IP in memory: authFailLimit failures inside
// authFailWindow block that IP for authBlockDuration (HTTP 429,
// including otherwise-valid requests from the same IP), and a
// successful authentication clears the counter. Audit writes are
// bounded too: the first failure in a window and the moment the
// limit trips are audited, everything in between (and while
// blocked) is only counted, never written line by line. The token
// itself is never logged.
const (
	authFailLimit     = 20
	authFailWindow    = time.Minute
	authBlockDuration = time.Minute
)

type authFailEntry struct {
	windowStart  time.Time
	failures     int
	blockedUntil time.Time
	suppressed   int // failures not individually audited
}

type authLimiter struct {
	mu      sync.Mutex
	entries map[string]*authFailEntry
	now     func() time.Time
}

func newAuthLimiter() *authLimiter {
	return &authLimiter{entries: map[string]*authFailEntry{}, now: time.Now}
}

// remoteIP extracts the source IP (without port/zone) for limiting
// and audit. Unparseable addresses fall back to the raw host part so
// they are still counted under a stable key.
func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// blocked reports whether ip is currently rate-limited and, if so,
// how long until it may retry. Blocked attempts are counted as
// suppressed audit events, not written.
func (l *authLimiter) blocked(ip string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[ip]
	if !ok {
		return 0, false
	}
	now := l.now()
	if now.Before(e.blockedUntil) {
		e.suppressed++
		return e.blockedUntil.Sub(now), true
	}
	return 0, false
}

type authFailureDecision struct {
	auditFirst bool // write the normal per-failure audit line
	triggered  bool // limit just tripped: write one summary line
	failures   int
	suppressed int
}

// recordFailure counts one failed authentication attempt from ip.
func (l *authLimiter) recordFailure(ip string) authFailureDecision {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.pruneLocked(now)
	e, ok := l.entries[ip]
	if !ok || now.Sub(e.windowStart) >= authFailWindow && !now.Before(e.blockedUntil) {
		e = &authFailEntry{windowStart: now}
		l.entries[ip] = e
	}
	e.failures++
	dec := authFailureDecision{failures: e.failures}
	switch {
	case e.failures == 1:
		dec.auditFirst = true
	case e.failures >= authFailLimit && !now.Before(e.blockedUntil):
		e.blockedUntil = now.Add(authBlockDuration)
		dec.triggered = true
		dec.suppressed = e.suppressed
	default:
		e.suppressed++
	}
	return dec
}

// recordSuccess clears ip's failure counter: a client that finally
// presents the right token is not punished for earlier typos.
func (l *authLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

// pruneLocked drops expired entries so a spray from many source IPs
// cannot grow the map without bound. Only scans once the map is
// large; the common case stays O(1).
func (l *authLimiter) pruneLocked(now time.Time) {
	if len(l.entries) <= 1024 {
		return
	}
	for ip, e := range l.entries {
		if now.Sub(e.windowStart) >= authFailWindow && !now.Before(e.blockedUntil) {
			delete(l.entries, ip)
		}
	}
}

// writeRateLimited answers 429 with a Retry-After hint.
func writeRateLimited(w http.ResponseWriter, retryAfter time.Duration) {
	secs := int(retryAfter.Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	http.Error(w, "too many failed authentication attempts, retry later", http.StatusTooManyRequests)
}
