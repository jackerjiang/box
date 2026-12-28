package main

import (
	"regexp"
	"strings"
)

var redactPatterns = []*regexp.Regexp{
	// Authorization headers / bearer tokens
	regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[^\s"']+`),
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}`),
	// token=/secret=/password= style assignments and query params
	regexp.MustCompile(`(?i)((?:token|secret|password|passwd|api[_-]?key|access[_-]?token)\s*[=:]\s*)[^\s&"']+`),
	// URLs with credentials or long query strings (subscription links)
	regexp.MustCompile(`(?i)(https?://)[^\s/@:"']+:[^\s/@:"']+@`),
	regexp.MustCompile(`(?i)(https?://[^\s?"']+\?)[^\s"']+`),
	// GitHub tokens
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	// Tailscale auth/API keys
	regexp.MustCompile(`(\btskey-[a-z]+-)[A-Za-z0-9\-]+`),
}

// redactText masks known secret values and common credential patterns.
func redactText(s string, secrets ...string) string {
	for _, secret := range secrets {
		if len(secret) >= 8 {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	for _, re := range redactPatterns {
		s = re.ReplaceAllString(s, "${1}***")
	}
	return s
}

func truncateOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... [truncated]"
}
