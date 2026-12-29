package main

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// authMiddleware enforces, in order: per-IP auth-failure rate
// limit, Origin rejection (DNS-rebinding protection), source CIDR
// allowlist, and Bearer token (constant-time). Every failure type
// counts toward the limit (including allowlist/Origin rejections);
// a success clears the counter. See authlimit.go.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hot-reload mcp_allow_cidrs / write permissions from
		// settings.ini before every request (mcp22).
		s.refreshSettings()
		ip := remoteIP(r.RemoteAddr)
		if retryAfter, blocked := s.authLimiter.blocked(ip); blocked {
			writeRateLimited(w, retryAfter)
			return
		}
		fail := func(reason string, status int, message string) {
			s.noteAuthFailure(r, ip, reason)
			if status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", "Bearer")
			}
			http.Error(w, message, status)
		}
		if r.Header.Get("Origin") != "" {
			fail("origin header present", http.StatusForbidden, "forbidden")
			return
		}
		if !s.sourceAllowed(r.RemoteAddr) {
			fail("source not in allowlist", http.StatusForbidden, "forbidden")
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
			fail("bad or missing bearer token", http.StatusUnauthorized, "unauthorized")
			return
		}
		s.authLimiter.recordSuccess(ip)
		next.ServeHTTP(w, r)
	})
}

// noteAuthFailure counts a failure and audits it within the bounds
// described in authlimit.go: first failure in a window verbatim,
// one summary line when the limit trips, nothing per-request in
// between or while blocked.
func (s *Server) noteAuthFailure(r *http.Request, ip, reason string) {
	dec := s.authLimiter.recordFailure(ip)
	switch {
	case dec.auditFirst:
		s.auditAuthFailure(r, reason)
	case dec.triggered:
		s.auditLine(fmt.Sprintf(
			"%s auth-rate-limit remote=%s failures=%d window_seconds=%d blocked_seconds=%d suppressed_audit=%d last_reason=%s",
			time.Now().Format(time.RFC3339), ip, dec.failures,
			int(authFailWindow.Seconds()), int(authBlockDuration.Seconds()),
			dec.suppressed, reason))
	}
}

func (s *Server) sourceAllowed(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, network := range s.cfgSnapshot().AllowCIDRs {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
