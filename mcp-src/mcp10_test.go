package main

import (
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// mrs fixtures are base64-embedded in mrs_fixture_test.go (contents
// and generation method documented there).

func TestMrsDomainEntriesMatchSource(t *testing.T) {
	data, err := mrsFixture(t, "domain.mrs"), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseMrsEntries(data, "domain")
	if err != nil {
		t.Fatal(err)
	}
	// "+.suffix.example.org" is stored as exact+suffix pair and
	// compacted back, so entries equal the source text exactly.
	want := []string{
		"*.wild.example.io",
		"+.suffix.example.org",
		".subonly.example.net",
		"exact.example.com",
		"plain.example.dev",
	}
	sort.Strings(entries)
	if strings.Join(entries, ",") != strings.Join(want, ",") {
		t.Fatalf("domain mrs entries = %v, want %v", entries, want)
	}
}

func TestMrsIPCIDREntriesMatchSource(t *testing.T) {
	data, err := mrsFixture(t, "ipcidr.mrs"), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseMrsEntries(data, "ipcidr")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"10.0.0.0/8",
		"192.168.1.0/24",
		"2001:db8::/32",
		"203.0.113.7/32",
	}
	sort.Strings(entries)
	if strings.Join(entries, ",") != strings.Join(want, ",") {
		t.Fatalf("ipcidr mrs entries = %v, want %v", entries, want)
	}
}

func TestMrsEvaluationSemantics(t *testing.T) {
	domainData, _ := mrsFixture(t, "domain.mrs"), error(nil)
	domainEntries, err := parseMrsEntries(domainData, "domain")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ domain, want string }{
		{"exact.example.com", "match"},
		{"sub.exact.example.com", "nomatch"},
		{"suffix.example.org", "match"},
		{"www.suffix.example.org", "match"},
		{"deep.www.suffix.example.org", "match"},
		{"subonly.example.net", "nomatch"},
		{"www.subonly.example.net", "match"},
		{"a.wild.example.io", "match"},
		{"a.b.wild.example.io", "nomatch"},
		{"wild.example.io", "nomatch"},
		{"plain.example.dev", "match"},
		{"google.com", "nomatch"},
	} {
		got, reason := evalDomainEntries("mrs-domain", domainEntries, matchInput{domain: tc.domain})
		if got != tc.want {
			t.Errorf("domain %s = %s (%s), want %s", tc.domain, got, reason, tc.want)
		}
	}

	ipData, _ := mrsFixture(t, "ipcidr.mrs"), error(nil)
	ipEntries, err := parseMrsEntries(ipData, "ipcidr")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ ip, want string }{
		{"10.0.0.0", "match"},
		{"10.255.255.255", "match"},
		{"11.0.0.0", "nomatch"},
		{"192.168.1.0", "match"},
		{"192.168.1.255", "match"},
		{"192.168.2.1", "nomatch"},
		{"203.0.113.7", "match"},
		{"203.0.113.8", "nomatch"},
		{"2001:db8::1", "match"},
		{"2001:db8:ffff::ffff", "match"},
		{"2001:db9::1", "nomatch"},
		{"8.8.8.8", "nomatch"},
	} {
		got, reason := evalIPCIDREntries("mrs-ip", ipEntries, matchInput{ip: net.ParseIP(tc.ip)})
		if got != tc.want {
			t.Errorf("ip %s = %s (%s), want %s", tc.ip, got, reason, tc.want)
		}
	}
}

func TestMrsCorruptAndMismatch(t *testing.T) {
	domainData, _ := mrsFixture(t, "domain.mrs"), error(nil)
	ipData, _ := mrsFixture(t, "ipcidr.mrs"), error(nil)
	cases := []struct {
		name     string
		data     []byte
		behavior string
	}{
		{"empty", nil, "domain"},
		{"garbage", []byte("MRS\x01binary"), "domain"},
		{"truncated", domainData[:len(domainData)/2], "domain"},
		{"behavior mismatch domain as ipcidr", domainData, "ipcidr"},
		{"behavior mismatch ipcidr as domain", ipData, "domain"},
		{"classical mrs", domainData, "classical"},
	}
	for _, tc := range cases {
		if _, err := parseMrsEntries(tc.data, tc.behavior); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

// RULE-SET,mrs-set through the resolver, and definite=false when a
// GEOIP rule precedes the mrs hit (via evalRuleWith ordering in
// toolMatchRule; here the resolver-level verdicts).
func TestMrsRuleSetThroughResolver(t *testing.T) {
	srv, cfgDir := setupRuleSetServer(t)
	for _, name := range []string{"domain.mrs", "ipcidr.mrs"} {
		data, err := mrsFixture(t, name), error(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "ruleset", name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg = append(cfg, []byte(`
  mrs-domain-set:
    type: http
    behavior: domain
    format: mrs
    path: ./ruleset/domain.mrs
  mrs-ip-set:
    type: http
    behavior: ipcidr
    format: mrs
    path: ./ruleset/ipcidr.mrs
`)...)
	// Appended keys land after rules: in the fixture; rewrite the
	// file with providers before rules instead.
	cfgText := strings.Replace(string(cfg), "rules:\n  - MATCH,DIRECT\n", "", 1) + "rules:\n  - MATCH,DIRECT\n"
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := srv.settings()
	if err != nil {
		t.Fatal(err)
	}
	resolver := srv.newRuleSetResolver(st)
	for _, tc := range []struct {
		name string
		in   matchInput
		want string
	}{
		{"mrs-domain-set", matchInput{domain: "www.suffix.example.org"}, "match"},
		{"mrs-domain-set", matchInput{domain: "google.com"}, "nomatch"},
		{"mrs-ip-set", matchInput{ip: net.ParseIP("10.1.2.3")}, "match"},
		{"mrs-ip-set", matchInput{ip: net.ParseIP("8.8.8.8")}, "nomatch"},
		{"mrs-ip-set", matchInput{domain: "a.com"}, "unevaluable"},
	} {
		got, reason := resolver.evalRuleSet(tc.name, tc.in, 0)
		if got != tc.want {
			t.Errorf("evalRuleSet(%s, %+v) = %s (%s), want %s", tc.name, tc.in, got, reason, tc.want)
		}
		if tc.want == "match" && !strings.Contains(reason, "命中") {
			t.Errorf("evalRuleSet(%s) match should carry matched detail: %s", tc.name, reason)
		}
	}
}
