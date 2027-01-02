package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Diagnostic tools added in mcp5 to close the gap with Quantumult X's
// MCP: request logs, rule matching explanation, DNS query/status, node
// detail, providers, core memory, connection closing and Tailscale
// peer detail. All controller traffic goes through the existing
// controllerClient (per-call derivation, no environment proxy,
// WithoutCancel + bounded budget, loopback-first dial).

// --- get_request_logs ---

var (
	// mihomo logrus text format:
	// time="2026-12-28T23:00:00+08:00" level=info msg="..."
	logrusRe = regexp.MustCompile(`time="([^"]*)"\s+level=(\w+)\s+msg="((?:[^"\\]|\\.)*)"`)
	// sing-box: +0800 2026-12-28 23:00:00 INFO [123] message
	singLogRe = regexp.MustCompile(`^([+-]\d{4}\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)\b\s*(.*)$`)
	// generic leading timestamp + level word
	genericLogRe = regexp.MustCompile(`^(\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2})?)\s+\[?(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\]?\s*:?\s*(.*)$`)
)

func normalizeLevel(l string) string {
	switch strings.ToLower(strings.TrimSpace(l)) {
	case "warn":
		return "warning"
	case "err":
		return "error"
	default:
		return strings.ToLower(strings.TrimSpace(l))
	}
}

func parseLogLine(line string) map[string]any {
	if m := logrusRe.FindStringSubmatch(line); m != nil {
		msg := m[3]
		if unq, err := strconv.Unquote(`"` + msg + `"`); err == nil {
			msg = unq
		}
		return map[string]any{"time": m[1], "level": normalizeLevel(m[2]), "message": msg}
	}
	if m := singLogRe.FindStringSubmatch(line); m != nil {
		return map[string]any{"time": m[1], "level": normalizeLevel(m[2]), "message": strings.TrimSpace(m[3])}
	}
	if m := genericLogRe.FindStringSubmatch(line); m != nil {
		return map[string]any{"time": m[1], "level": normalizeLevel(m[2]), "message": strings.TrimSpace(m[3])}
	}
	return map[string]any{"message": line}
}

// readFileTail returns at most maxBytes from the end of path.
func readFileTail(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	offset := int64(0)
	if fi.Size() > maxBytes {
		offset = fi.Size() - maxBytes
	}
	buf := make([]byte, fi.Size()-offset)
	if _, err := f.ReadAt(buf, offset); err != nil && len(buf) > 0 {
		// Short read at EOF is fine; other errors surface via empty buf.
		if offset == 0 {
			return nil, err
		}
	}
	if offset > 0 {
		// Drop the partial first line.
		if i := strings.IndexByte(string(buf), '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	return buf, nil
}

func (s *Server) toolGetRequestLogs(_ context.Context, args map[string]any) (any, error) {
	limit := argInt(args, "limit", 100, 1, 500)
	level := normalizeLevel(argString(args, "level"))
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	bin := st.get("bin_name", "mihomo")
	if bin != filepath.Base(bin) || strings.Contains(bin, "..") {
		return nil, fmt.Errorf("invalid bin_name in settings.ini")
	}
	// box.service redirects core stdout/stderr to run/<bin>.log
	// (bin_log), rotating the previous run to <bin>.old.log. File tail
	// gives real history, unlike the controller /logs websocket which
	// only streams new lines.
	path := filepath.Join(s.paths.runDir(), bin+".log")
	data, err := readFileTail(path, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("读取核心日志失败 (%s): %w; 核心可能从未启动过, 可用 get_logs(file=runs) 看模块日志", path, err)
	}
	secret := s.currentControllerSecret()
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	entries := []map[string]any{}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		e := parseLogLine(line)
		if level != "" {
			if lv, _ := e["level"].(string); lv != level {
				continue
			}
		}
		e["message"] = truncateOutput(redactText(e["message"].(string), s.token, secret), 2048)
		entries = append(entries, e)
	}
	total := len(entries)
	if total > limit {
		entries = entries[total-limit:]
	}
	return map[string]any{
		"source":        path,
		"bin_name":      bin,
		"level_filter":  level,
		"matched_lines": total,
		"returned":      len(entries),
		"entries":       entries,
		"note":          "核心 stdout/stderr 日志尾部(启动时截断, 上一轮在 .old.log)。mihomo 的请求级日志需 log-level=info 及以上才有; level=error 时这里只有错误行。",
	}, nil
}

// --- match_rule ---

type matchInput struct {
	domain  string
	ip      net.IP
	ips     []net.IP // auto-resolved candidates (mcp12); ip stays the explicit/first one
	port    int
	srcIP   net.IP
	srcPort int
	process string
	network string // tcp|udp, "" when unknown
	inType  string // inbound type (TUN/REDIR/TPROXY/SOCKS/HTTP...), "" when unknown
	ipNote  string // why no usable IP (fake-ip filtered / resolve failed / sing-box)
}

// candidateIPs returns every destination IP to evaluate IP rules
// against: the explicit ip, or all auto-resolved addresses.
func (in matchInput) candidateIPs() []net.IP {
	if len(in.ips) > 0 {
		return in.ips
	}
	if in.ip != nil {
		return []net.IP{in.ip}
	}
	return nil
}

func (in matchInput) noIPReason() string {
	if in.ipNote != "" {
		return in.ipNote
	}
	return "未提供目标 IP, 域名解析结果未知, 无法判断是否落入该网段"
}

// normalizeRuleType maps controller API rule types to config-form
// types. mihomo /rules reports API forms (DomainSuffix, RuleSet,
// IPCIDR, DstPort, Match, ...; constant/rule.go RuleType.String),
// while config files and classical provider entries use DOMAIN-SUFFIX
// / RULE-SET / IP-CIDR / DST-PORT / MATCH. sing-box clash API uses
// snake_case forms (domain_suffix, ip_cidr, rule_set, final).
// Evaluating only config forms made every API-form rule unevaluable
// on device (mcp10: 34 RULE-SET rules skipped). Unknown types pass
// through upper-cased.
func normalizeRuleType(t string) string {
	key := strings.ToUpper(strings.TrimSpace(t))
	key = strings.ReplaceAll(key, "_", "-")
	switch key {
	case "DOMAIN":
		return "DOMAIN"
	case "DOMAINSUFFIX", "DOMAIN-SUFFIX":
		return "DOMAIN-SUFFIX"
	case "DOMAINKEYWORD", "DOMAIN-KEYWORD":
		return "DOMAIN-KEYWORD"
	case "DOMAINREGEX", "DOMAIN-REGEX":
		return "DOMAIN-REGEX"
	case "DOMAINWILDCARD", "DOMAIN-WILDCARD":
		return "DOMAIN-WILDCARD"
	case "GEOSITE":
		return "GEOSITE"
	case "GEOIP":
		return "GEOIP"
	case "SRCGEOIP", "SRC-GEOIP":
		return "SRC-GEOIP"
	case "IPASN", "IP-ASN":
		return "IP-ASN"
	case "SRCIPASN", "SRC-IP-ASN":
		return "SRC-IP-ASN"
	case "IPCIDR", "IP-CIDR":
		return "IP-CIDR"
	case "IPCIDR6", "IP-CIDR6":
		return "IP-CIDR6"
	case "SRCIPCIDR", "SRC-IP-CIDR", "SOURCE-IP-CIDR":
		return "SRC-IP-CIDR"
	case "IPSUFFIX", "IP-SUFFIX":
		return "IP-SUFFIX"
	case "SRCIPSUFFIX", "SRC-IP-SUFFIX":
		return "SRC-IP-SUFFIX"
	case "SRCPORT", "SRC-PORT", "SOURCE-PORT":
		return "SRC-PORT"
	case "DSTPORT", "DST-PORT", "PORT":
		return "DST-PORT"
	case "INPORT", "IN-PORT":
		return "IN-PORT"
	case "INUSER", "IN-USER":
		return "IN-USER"
	case "INNAME", "IN-NAME":
		return "IN-NAME"
	case "INTYPE", "IN-TYPE":
		return "IN-TYPE"
	case "PROCESSNAME", "PROCESS-NAME":
		return "PROCESS-NAME"
	case "PROCESSPATH", "PROCESS-PATH":
		return "PROCESS-PATH"
	case "PROCESSNAMEREGEX", "PROCESS-NAME-REGEX":
		return "PROCESS-NAME-REGEX"
	case "PROCESSPATHREGEX", "PROCESS-PATH-REGEX":
		return "PROCESS-PATH-REGEX"
	case "PROCESSNAMEWILDCARD", "PROCESS-NAME-WILDCARD":
		return "PROCESS-NAME-WILDCARD"
	case "PROCESSPATHWILDCARD", "PROCESS-PATH-WILDCARD":
		return "PROCESS-PATH-WILDCARD"
	case "REMATCHNAME", "REMATCH-NAME":
		return "REMATCH-NAME"
	case "RULESET", "RULE-SET":
		return "RULE-SET"
	case "SUBRULES", "SUB-RULE", "SUB-RULES":
		return "SUB-RULE"
	case "MATCH", "FINAL":
		return "MATCH"
	default:
		return key
	}
}

// evalRule returns ("match"|"nomatch"|"unevaluable", reason) without
// a rule-provider resolver (RULE-SET stays unevaluable); match_rule
// uses evalRuleWith with a resolver. Logic rules still evaluate.
func evalRule(r ruleEntry, in matchInput) (string, string) {
	return evalRuleWith(r, in, nil, 0)
}

// evalBasicRule evaluates single non-logic, non-RULE-SET rules.
func evalBasicRule(r ruleEntry, in matchInput) (string, string) {
	typ := normalizeRuleType(r.Type)
	payload := strings.TrimSpace(r.Payload)
	// Strip trailing rule options the core may keep in payload.
	for _, suffix := range []string{",no-resolve", ",src"} {
		payload = strings.TrimSuffix(payload, suffix)
	}
	switch typ {
	case "MATCH", "FINAL":
		return "match", ""
	case "DOMAIN":
		if in.domain == "" {
			return "nomatch", "未提供域名, 纯 IP 连接不命中域名规则"
		}
		if strings.EqualFold(in.domain, payload) {
			return "match", ""
		}
		return "nomatch", ""
	case "DOMAIN-SUFFIX":
		if in.domain == "" {
			return "nomatch", "未提供域名"
		}
		p := strings.ToLower(strings.TrimPrefix(payload, "."))
		if in.domain == p || strings.HasSuffix(in.domain, "."+p) {
			return "match", ""
		}
		return "nomatch", ""
	case "DOMAIN-KEYWORD":
		if in.domain == "" {
			return "nomatch", "未提供域名"
		}
		if strings.Contains(in.domain, strings.ToLower(payload)) {
			return "match", ""
		}
		return "nomatch", ""
	case "DOMAIN-REGEX":
		if in.domain == "" {
			return "nomatch", "未提供域名"
		}
		re, err := regexp.Compile("(?i)" + payload)
		if err != nil {
			return "unevaluable", "正则无法编译: " + err.Error()
		}
		if re.MatchString(in.domain) {
			return "match", ""
		}
		return "nomatch", ""
	case "DOMAIN-WILDCARD":
		if in.domain == "" {
			return "nomatch", "未提供域名"
		}
		if matchWildcardDomain(strings.ToLower(payload), in.domain) {
			return "match", ""
		}
		return "nomatch", ""
	case "IP-CIDR", "IP-CIDR6":
		cands := in.candidateIPs()
		if len(cands) == 0 {
			return "unevaluable", in.noIPReason()
		}
		_, network, err := net.ParseCIDR(payload)
		if err != nil {
			// Bare IP payload.
			if pip := net.ParseIP(payload); pip != nil {
				for _, c := range cands {
					if pip.Equal(c) {
						return "match", ""
					}
				}
				return "nomatch", ""
			}
			return "unevaluable", "网段无法解析: " + payload
		}
		// Multiple resolved IPs: any candidate inside the range is a
		// match (the core may pick any of them); assumptions list all.
		for _, c := range cands {
			if network.Contains(c) {
				return "match", ""
			}
		}
		return "nomatch", ""
	case "IP-SUFFIX":
		cands := in.candidateIPs()
		if len(cands) == 0 {
			return "unevaluable", in.noIPReason()
		}
		for _, c := range cands {
			if matchIPSuffix(payload, c) {
				return "match", ""
			}
		}
		return "nomatch", ""
	case "NETWORK":
		if in.network == "" {
			return "unevaluable", "未提供网络类型 (network: tcp|udp)"
		}
		if strings.EqualFold(in.network, payload) {
			return "match", ""
		}
		return "nomatch", ""
	case "IN-TYPE":
		if in.inType == "" {
			return "unevaluable", "未提供入站类型 (in_type: TUN/REDIR/TPROXY/SOCKS/HTTP 等), 不做假设"
		}
		if strings.EqualFold(in.inType, payload) {
			return "match", ""
		}
		return "nomatch", ""
	case "SRC-IP-CIDR":
		if in.srcIP == nil {
			return "unevaluable", "未提供源 IP (src_ip)"
		}
		_, network, err := net.ParseCIDR(payload)
		if err != nil {
			return "unevaluable", "网段无法解析: " + payload
		}
		if network.Contains(in.srcIP) {
			return "match", ""
		}
		return "nomatch", ""
	case "DST-PORT":
		if in.port == 0 {
			return "unevaluable", "未提供目标端口 (port)"
		}
		if matchPortSpec(payload, in.port) {
			return "match", ""
		}
		return "nomatch", ""
	case "SRC-PORT":
		if in.srcPort == 0 {
			return "unevaluable", "未提供源端口 (src_port)"
		}
		if matchPortSpec(payload, in.srcPort) {
			return "match", ""
		}
		return "nomatch", ""
	case "PROCESS-NAME":
		if in.process == "" {
			return "unevaluable", "未提供进程名 (process)"
		}
		if strings.EqualFold(in.process, payload) {
			return "match", ""
		}
		return "nomatch", ""
	case "PROCESS-PATH":
		if in.process == "" {
			return "unevaluable", "未提供进程名/路径 (process)"
		}
		if strings.Contains(strings.ToLower(in.process), strings.ToLower(payload)) {
			return "match", ""
		}
		return "nomatch", ""
	case "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		if in.process == "" {
			return "unevaluable", "未提供进程名/路径 (process), 不做假设"
		}
		re, err := regexp.Compile("(?i)" + payload)
		if err != nil {
			return "unevaluable", "正则无法编译: " + err.Error()
		}
		if re.MatchString(in.process) {
			return "match", ""
		}
		return "nomatch", ""
	case "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD":
		if in.process == "" {
			return "unevaluable", "未提供进程名/路径 (process), 不做假设"
		}
		if matchWildcardDomain(strings.ToLower(payload), strings.ToLower(in.process)) {
			return "match", ""
		}
		return "nomatch", ""
	case "IN-PORT":
		return "unevaluable", "未提供入站端口输入, 本地无法求值"
	case "IN-NAME":
		return "unevaluable", "未提供入站名输入, 本地无法求值"
	case "IN-USER":
		return "unevaluable", "未提供入站用户输入, 本地无法求值"
	case "UID":
		return "unevaluable", "未提供进程 UID 输入, 本地无法求值"
	case "DSCP":
		return "unevaluable", "未提供 DSCP 输入, 本地无法求值"
	default:
		// GEOIP/GEOSITE/SUB-RULE/IN-TYPE/NETWORK/UID/IP-SUFFIX/...
		// need core-side data (geo databases, connection metadata)
		// that is not available for offline evaluation. RULE-SET and
		// AND/OR/NOT are handled in evalRuleWith (ruleset.go).
		return "unevaluable", typ + " 需核心内部数据(geo 库/连接元数据), 本地无法求值, 可能在此之前已命中"
	}
}

// matchIPSuffix implements mihomo IP-SUFFIX: payload "1.2.3.4/24"
// matches when the last 24 bits of the address equal the payload's.
func matchIPSuffix(payload string, ip net.IP) bool {
	suffixIP, network, err := net.ParseCIDR(payload)
	if err != nil {
		return false
	}
	ones, bits := network.Mask.Size()
	if bits == 0 {
		return false
	}
	a, b := ip, suffixIP
	if bits == 32 {
		a, b = ip.To4(), suffixIP.To4()
	} else {
		a, b = ip.To16(), suffixIP.To16()
	}
	if a == nil || b == nil || len(a) != len(b) {
		return false
	}
	// Compare the trailing `ones` bits.
	for i := 0; i < ones; i++ {
		byteIdx := len(a) - 1 - i/8
		bit := uint(i % 8)
		if (a[byteIdx]>>bit)&1 != (b[byteIdx]>>bit)&1 {
			return false
		}
	}
	return true
}

// matchWildcardDomain handles mihomo DOMAIN-WILDCARD patterns such as
// "*.example.com" and "+.example.com" (suffix incl. apex).
func matchWildcardDomain(pattern, domain string) bool {
	if strings.HasPrefix(pattern, "+.") {
		suffix := pattern[2:]
		return domain == suffix || strings.HasSuffix(domain, "."+suffix)
	}
	// Convert glob to regex: * = one-or-more chars within/across labels
	// (mihomo semantics are glob-like), ? = single char.
	var b strings.Builder
	b.WriteString("^")
	for _, c := range pattern {
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(domain)
}

// matchPortSpec handles "443", "80/443", "1000-2000", comma mixes.
func matchPortSpec(spec string, port int) bool {
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool {
		return r == '/' || r == ','
	}) {
		part = strings.TrimSpace(part)
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
			hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 == nil && err2 == nil && port >= loN && port <= hiN {
				return true
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n == port {
			return true
		}
	}
	return false
}

// resolvePolicyChain follows group selections to the final node.
func resolvePolicyChain(proxies map[string]proxyEntry, start string) []map[string]any {
	chain := []map[string]any{}
	seen := map[string]bool{}
	cur := start
	for cur != "" && !seen[cur] && len(chain) < 16 {
		seen[cur] = true
		p, ok := proxies[cur]
		if !ok {
			chain = append(chain, map[string]any{"name": cur, "type": "builtin/unknown"})
			break
		}
		entry := map[string]any{"name": cur, "type": p.Type}
		if len(p.All) > 0 {
			entry["now"] = p.Now
		}
		if len(p.History) > 0 {
			entry["delay_ms"] = p.History[len(p.History)-1].Delay
		}
		chain = append(chain, entry)
		if len(p.All) == 0 || p.Now == "" {
			break
		}
		cur = p.Now
	}
	return chain
}

// autoResolveMatchIP resolves domain via the mihomo controller
// /dns/query (A, then AAAA) and fills in.ips with usable addresses.
// Fake-IP results (inside dns.fake-ip-range, default 198.18.0.1/16)
// are discarded: IP rules then stay unevaluable with the reason in
// in.ipNote. Returns the assumption line describing what happened.
func (s *Server) autoResolveMatchIP(ctx context.Context, st *Settings, domain string, in *matchInput) string {
	bin := st.get("bin_name", "mihomo")
	if bin != "mihomo" {
		in.ipNote = "当前内核 " + bin + " 无 /dns/query, 未自动解析域名, IP 类规则无法求值 (可显式传 ip)"
		return "ip 未自动解析: " + bin + " 不支持 /dns/query"
	}
	fakeRange := s.fakeIPRange(st)
	var resolved, faked []string
	for _, qtype := range []string{"A", "AAAA"} {
		answers, err := s.dnsQueryAnswers(ctx, domain, qtype)
		if err != nil {
			in.ipNote = "自动解析域名失败 (" + err.Error() + "), IP 类规则无法求值 (可显式传 ip)"
			return "ip 自动解析失败: " + err.Error()
		}
		for _, a := range answers {
			ip := net.ParseIP(a)
			if ip == nil {
				continue
			}
			if fakeRange != nil && fakeRange.Contains(ip) {
				faked = append(faked, a)
				continue
			}
			resolved = append(resolved, a)
			in.ips = append(in.ips, ip)
		}
		if len(in.ips) > 0 {
			break
		}
	}
	if len(in.ips) == 0 {
		if len(faked) > 0 {
			in.ipNote = "自动解析只得到 fake-ip 地址 (" + strings.Join(faked, ", ") + "), 不采用, IP 类规则无法求值 (可显式传 ip)"
			return "ip 自动解析得到 fake-ip " + strings.Join(faked, ", ") + ", 已丢弃不采用"
		}
		in.ipNote = "自动解析域名无 A/AAAA 应答, IP 类规则无法求值 (可显式传 ip)"
		return "ip 自动解析无应答"
	}
	in.ip = in.ips[0]
	note := "ip=" + strings.Join(resolved, ", ") + " (经核心 DNS 自动解析, 任一落入网段即命中)"
	if len(faked) > 0 {
		note += "; fake-ip " + strings.Join(faked, ", ") + " 已丢弃"
	}
	return note
}

// fakeIPRange reads dns.fake-ip-range from the mihomo config,
// defaulting to 198.18.0.1/16 (mihomo's own default).
func (s *Server) fakeIPRange(st *Settings) *net.IPNet {
	raw := "198.18.0.1/16"
	if data, err := os.ReadFile(resolveCoreConfigPath(s.paths, st, "mihomo")); err == nil {
		if v, ok := parseMihomoDNSStatus(string(data))["fake_ip_range"].(string); ok && v != "" {
			raw = v
		}
	}
	_, network, err := net.ParseCIDR(raw)
	if err != nil {
		return nil
	}
	return network
}

// dnsQueryAnswers returns the address strings of A/AAAA answers.
func (s *Server) dnsQueryAnswers(ctx context.Context, name, qtype string) ([]string, error) {
	path := "/dns/query?name=" + url.QueryEscape(name) + "&type=" + qtype
	raw, err := s.controller.doTimeout(ctx, http.MethodGet, path, nil, 10*time.Second)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := decodeJSON(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse /dns/query: %w", err)
	}
	var out []string
	for _, a := range resp.Answer {
		if a.Type == 1 || a.Type == 28 { // A / AAAA
			out = append(out, a.Data)
		}
	}
	return out, nil
}

// errMatchRulesFetch marks a /rules fetch failure inside
// evalMatchRule so diagnose_domain can degrade to its other
// sections instead of failing the whole diagnosis.
var errMatchRulesFetch = errors.New("fetch rules")

func (s *Server) toolMatchRule(ctx context.Context, args map[string]any) (any, error) {
	return s.evalMatchRule(ctx, args)
}

// evalMatchRule is the shared local rule evaluation behind
// match_rule and diagnose_domain (mcp27): same RULE-SET local
// cache evaluation (incl. mrs), assume_defaults handling and
// definite/assumptions semantics for both tools.
func (s *Server) evalMatchRule(ctx context.Context, args map[string]any) (map[string]any, error) {
	assumeDefaults := argBool(args, "assume_defaults", true)
	in := matchInput{
		domain:  strings.ToLower(strings.TrimSuffix(argString(args, "domain"), ".")),
		port:    argInt(args, "port", 0, 0, 65535),
		srcPort: argInt(args, "src_port", 0, 0, 65535),
		process: argString(args, "process"),
		network: strings.ToLower(argString(args, "network")),
		inType:  argString(args, "in_type"),
	}
	if in.network != "" && in.network != "tcp" && in.network != "udp" {
		return nil, fmt.Errorf("network 只能是 tcp 或 udp: %s", in.network)
	}
	if v := argString(args, "ip"); v != "" {
		in.ip = net.ParseIP(v)
		if in.ip == nil {
			return nil, fmt.Errorf("ip 不是合法 IP 地址: %s", v)
		}
	}
	if v := argString(args, "src_ip"); v != "" {
		in.srcIP = net.ParseIP(v)
		if in.srcIP == nil {
			return nil, fmt.Errorf("src_ip 不是合法 IP 地址: %s", v)
		}
	}
	if in.domain == "" && in.ip == nil {
		return nil, fmt.Errorf("至少提供 domain 或 ip 之一")
	}
	st, err := s.requireControllerCore()
	if err != nil {
		return nil, err
	}
	// mcp12: fill missing connection inputs with stated assumptions
	// so rules that only lacked port/IP/network become evaluable.
	// Explicit arguments always win; assume_defaults=false restores
	// mcp11 behaviour exactly.
	assumptions := []string{}
	if assumeDefaults {
		if in.port == 0 {
			in.port = 443
			assumptions = append(assumptions, "port=443 (默认假设, 未显式传 port)")
		}
		if in.network == "" {
			in.network = "tcp"
			assumptions = append(assumptions, "network=tcp (默认假设, 未显式传 network)")
		}
		if in.domain != "" && in.ip == nil {
			note := s.autoResolveMatchIP(ctx, st, in.domain, &in)
			assumptions = append(assumptions, note)
		}
	}
	rules, err := s.fetchRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errMatchRulesFetch, err)
	}
	out := map[string]any{
		"input": map[string]any{
			"domain": in.domain, "ip": argString(args, "ip"),
			"port": in.port, "src_ip": argString(args, "src_ip"),
			"src_port": in.srcPort, "process": in.process,
			"network": in.network, "in_type": in.inType,
			"assume_defaults": assumeDefaults,
		},
		"assumptions": assumptions,
		"total_rules": len(rules),
		"note": "近似解释: 按 /rules 顺序本地求值 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX/DOMAIN-WILDCARD/IP-CIDR(6)/SRC-IP-CIDR/DST-PORT/SRC-PORT/PROCESS-NAME/PATH/MATCH、AND/OR/NOT 逻辑组合(三值逻辑), 以及 RULE-SET 的本地缓存文件(classical/domain/ipcidr, format yaml/text; sing-box 仅 local source)。" +
			"GEOIP/GEOSITE、sing-box binary 规则集、provider 文件缺失等仍无法本地求值（mihomo format=mrs 已可本地求值）, 列在 skipped_unevaluable 中——它们排在命中规则之前时, 实际命中可能更靠前, definite=false。assume_defaults=true(默认)时缺失的 port/network 按 443/tcp 假设、域名经核心 DNS 自动解析补 IP(fake-ip 结果不采用), 全部列在 assumptions 中, definite=true 也是带这些假设的判定; 传 assume_defaults=false 关闭。实际命中以 get_connections 的 rule/chains 为准。",
	}
	resolver := s.newRuleSetResolver(st)
	skipped := []map[string]any{}
	skippedCount := 0
	var matched *ruleEntry
	matchedIdx := -1
	matchedDetail := ""
	for i, r := range rules {
		verdict, reason := evalRuleWith(r, in, resolver, 0)
		switch verdict {
		case "match":
			rr := r
			matched, matchedIdx, matchedDetail = &rr, i, reason
		case "unevaluable":
			skippedCount++
			if len(skipped) < 50 {
				skipped = append(skipped, map[string]any{
					"index": i, "type": r.Type, "payload": r.Payload,
					"proxy": r.Proxy, "reason": reason,
				})
			}
		}
		if matched != nil {
			break
		}
	}
	out["skipped_unevaluable_count"] = skippedCount
	out["skipped_unevaluable"] = skipped
	if matched == nil {
		out["matched"] = nil
		out["note"] = out["note"].(string) + " 未找到确定命中的规则(且无 MATCH 兜底)。"
		return out, nil
	}
	out["matched"] = map[string]any{
		"index": matchedIdx, "type": matched.Type,
		"payload": matched.Payload, "proxy": matched.Proxy,
	}
	if matchedDetail != "" {
		out["matched_detail"] = matchedDetail
	}
	out["definite"] = skippedCount == 0
	if skippedCount == 0 && len(assumptions) > 0 {
		out["definite_note"] = "definite=true 是带 assumptions 中假设的判定(默认端口/网络/自动解析 IP), 显式传参可消除假设"
	}
	if proxies, err := s.fetchProxies(ctx); err == nil {
		out["policy_chain"] = resolvePolicyChain(proxies, matched.Proxy)
	} else {
		out["policy_chain_error"] = err.Error()
	}
	return out, nil
}

// --- query_dns ---

var dnsTypeRe = regexp.MustCompile(`^[A-Za-z]{1,10}$`)

func (s *Server) toolQueryDNS(ctx context.Context, args map[string]any) (any, error) {
	name := argString(args, "name")
	if name == "" || strings.ContainsAny(name, " \t/") {
		return nil, fmt.Errorf("name is required (域名, 如 example.com)")
	}
	qtype := strings.ToUpper(argString(args, "type"))
	if qtype == "" {
		qtype = "A"
	}
	if !dnsTypeRe.MatchString(qtype) {
		return nil, fmt.Errorf("type 不合法: %s (如 A/AAAA/CNAME/TXT/MX)", qtype)
	}
	st, err := s.requireControllerCore()
	if err != nil {
		return nil, err
	}
	if bin := st.get("bin_name", "mihomo"); bin != "mihomo" {
		return nil, fmt.Errorf("query_dns 仅 mihomo 支持 (controller /dns/query); 当前内核 %s 的 Clash API 不提供 DNS 查询, 可改用 get_dns_status 看 DNS 配置", bin)
	}
	path := "/dns/query?name=" + url.QueryEscape(name) + "&type=" + url.QueryEscape(qtype)
	raw, err := s.controller.doTimeout(ctx, http.MethodGet, path, nil, 10*time.Second)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Status   int `json:"Status"`
		Question []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
		} `json:"Question"`
		Answer []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
			TTL  int    `json:"TTL"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := decodeJSON(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse /dns/query: %w", err)
	}
	answers := []map[string]any{}
	for _, a := range resp.Answer {
		answers = append(answers, map[string]any{
			"name": a.Name, "type": a.Type, "ttl": a.TTL, "data": a.Data,
		})
	}
	return map[string]any{
		"name": name, "type": qtype, "status": resp.Status,
		"answers": answers, "answer_count": len(answers),
		"note": "经核心 DNS 解析(受 fake-ip/nameserver-policy 影响, fake-ip 模式下 A 记录可能是 198.18.x.x 假地址)。status 为 DNS RCODE, 0=NOERROR。",
	}, nil
}

// --- get_dns_status ---

// maskNameserver keeps scheme://host[:port] of a DoH/DoT nameserver
// and hides credentials/path/query; plain IPs/hostnames pass through.
func maskNameserver(v string) string {
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	if i := strings.Index(v, "#"); i >= 0 { // mihomo "#网卡名" suffix etc.
		v = v[:i]
	}
	if rel, _, ok := urlMaskSpan(v, false); ok {
		return v[:rel] + "***"
	}
	return v
}

// yamlSectionLines returns the lines of a top-level YAML mapping
// section (e.g. "dns:") with their indent widths.
func yamlSectionLines(content, section string) []struct {
	indent int
	text   string
} {
	var out []struct {
		indent int
		text   string
	}
	inSection := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inSection {
			if trimmed == section+":" {
				inSection = true
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			break // next top-level key
		}
		out = append(out, struct {
			indent int
			text   string
		}{indent, trimmed})
	}
	return out
}

func parseMihomoDNSStatus(content string) map[string]any {
	lines := yamlSectionLines(content, "dns")
	out := map[string]any{"present": len(lines) > 0}
	if len(lines) == 0 {
		out["note"] = "核心配置无 dns 段, 使用内核默认 DNS 行为"
		return out
	}
	baseIndent := lines[0].indent
	scalars := map[string]string{}
	lists := map[string][]string{}
	policyKeys := []string{}
	var curList string
	var curMap string
	for _, ln := range lines {
		if ln.indent == baseIndent {
			curList, curMap = "", ""
			key, val, ok := strings.Cut(ln.text, ":")
			if !ok {
				continue
			}
			key, val = strings.TrimSpace(key), strings.TrimSpace(val)
			switch {
			case val == "":
				// Block list or nested map follows.
				if key == "nameserver-policy" {
					curMap = key
				} else {
					curList = key
				}
			case strings.HasPrefix(val, "["):
				inner := strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
				items := []string{}
				for _, it := range strings.Split(inner, ",") {
					if it = strings.TrimSpace(it); it != "" {
						items = append(items, strings.Trim(it, `"'`))
					}
				}
				lists[key] = items
			default:
				scalars[key] = strings.Trim(val, `"'`)
			}
			continue
		}
		// Deeper lines: list items or nested-map keys.
		if strings.HasPrefix(ln.text, "-") {
			if curList != "" {
				item := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
				lists[curList] = append(lists[curList], strings.Trim(item, `"'`))
			}
			continue
		}
		if curMap == "nameserver-policy" {
			if key, _, ok := strings.Cut(ln.text, ":"); ok {
				policyKeys = append(policyKeys, strings.Trim(strings.TrimSpace(key), `"'`))
			}
		}
	}
	for _, k := range []string{"enable", "listen", "enhanced-mode", "fake-ip-range",
		"ipv6", "respect-rules", "prefer-h3", "use-hosts", "use-system-hosts",
		"fake-ip-filter-mode", "default-nameserver-mode"} {
		if v, ok := scalars[k]; ok {
			out[strings.ReplaceAll(k, "-", "_")] = v
		}
	}
	for _, k := range []string{"nameserver", "default-nameserver", "fallback",
		"proxy-server-nameserver", "direct-nameserver"} {
		if items, ok := lists[k]; ok {
			masked := make([]string, 0, len(items))
			for _, it := range items {
				masked = append(masked, maskNameserver(it))
			}
			out[strings.ReplaceAll(k, "-", "_")] = masked
		}
	}
	if items, ok := lists["fake-ip-filter"]; ok {
		out["fake_ip_filter_count"] = len(items)
	}
	if len(policyKeys) > 0 {
		sort.Strings(policyKeys)
		out["nameserver_policy_keys"] = policyKeys
	}
	return out
}

func parseSingboxDNSStatus(content string) map[string]any {
	out := map[string]any{"present": false}
	var cfg struct {
		DNS *struct {
			Servers []struct {
				Tag     string `json:"tag"`
				Type    string `json:"type"`
				Address string `json:"address"`
				Server  string `json:"server"`
			} `json:"servers"`
			Rules    []json.RawMessage `json:"rules"`
			Final    string            `json:"final"`
			Strategy string            `json:"strategy"`
		} `json:"dns"`
	}
	if err := json.Unmarshal([]byte(content), &cfg); err != nil || cfg.DNS == nil {
		out["note"] = "核心配置无 dns 段或 JSON 无法解析"
		return out
	}
	out["present"] = true
	servers := []map[string]any{}
	for _, sv := range cfg.DNS.Servers {
		addr := sv.Address
		if addr == "" {
			addr = sv.Server
		}
		servers = append(servers, map[string]any{
			"tag": sv.Tag, "type": sv.Type, "address": maskNameserver(addr),
		})
	}
	out["servers"] = servers
	out["rules_count"] = len(cfg.DNS.Rules)
	out["final"] = cfg.DNS.Final
	out["strategy"] = cfg.DNS.Strategy
	return out
}

func (s *Server) toolGetDNSStatus(_ context.Context, _ map[string]any) (any, error) {
	path, bin, err := s.resolveConfigTarget("core")
	if err != nil {
		return nil, err
	}
	if bin != "mihomo" && bin != "sing-box" {
		return nil, fmt.Errorf("get_dns_status 仅支持 mihomo/sing-box 配置解析; 当前内核 %s, 可用 get_config_file 查看其 DNS 配置", bin)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read core config: %w", err)
	}
	var out map[string]any
	if bin == "sing-box" {
		out = parseSingboxDNSStatus(string(data))
	} else {
		out = parseMihomoDNSStatus(string(data))
	}
	out["bin_name"] = bin
	out["config_path"] = path
	out["note"] = "来自配置文件 dns 段(非运行时状态); nameserver 只保留 scheme://host, 凭据/路径/query 已隐藏。"
	return out, nil
}

// --- get_node_detail ---

// findYAMLProxyEntry extracts the proxies: list item whose name matches,
// as raw text (caller redacts). Best-effort indentation parsing.
func findYAMLProxyEntry(content, name string) string {
	lines := strings.Split(content, "\n")
	inProxies := false
	var block []string
	blockIndent := -1
	flush := func() string {
		if block == nil {
			return ""
		}
		text := strings.Join(block, "\n")
		// name may be quoted; compare after trimming quotes/spaces.
		for _, l := range block {
			t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "-"))
			if k, v, ok := strings.Cut(t, ":"); ok && strings.TrimSpace(k) == "name" {
				if strings.Trim(strings.TrimSpace(v), `"'`) == name {
					return text
				}
			}
		}
		return ""
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inProxies {
			if trimmed == "proxies:" {
				inProxies = true
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if block != nil {
				block = append(block, line)
			}
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			break
		}
		if strings.HasPrefix(trimmed, "-") && (blockIndent < 0 || indent == blockIndent) {
			if found := flush(); found != "" {
				return found
			}
			blockIndent = indent
			block = []string{line}
			continue
		}
		if block != nil {
			block = append(block, line)
		}
	}
	return flush()
}

func findJSONOutboundEntry(content, name string) string {
	var cfg struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(content), &cfg); err != nil {
		return ""
	}
	for _, raw := range cfg.Outbounds {
		var head struct {
			Tag string `json:"tag"`
		}
		if json.Unmarshal(raw, &head) == nil && head.Tag == name {
			var pretty bytes.Buffer
			if json.Indent(&pretty, raw, "", "  ") == nil {
				return pretty.String()
			}
			return string(raw)
		}
	}
	return ""
}

func (s *Server) toolGetNodeDetail(ctx context.Context, args map[string]any) (any, error) {
	name := argString(args, "name")
	if name == "" {
		return nil, fmt.Errorf("name is required (节点或策略组名)")
	}
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	raw, err := s.controller.get(ctx, "/proxies/"+escapeSegment(name))
	if err != nil {
		return nil, err
	}
	var p struct {
		Name         string   `json:"name"`
		Type         string   `json:"type"`
		Alive        *bool    `json:"alive"`
		UDP          *bool    `json:"udp"`
		XUDP         *bool    `json:"xudp"`
		TFO          *bool    `json:"tfo"`
		Now          string   `json:"now"`
		All          []string `json:"all"`
		ProviderName string   `json:"provider-name"`
		History      []struct {
			Time  string `json:"time"`
			Delay int    `json:"delay"`
		} `json:"history"`
	}
	if err := decodeJSON(raw, &p); err != nil {
		return nil, fmt.Errorf("parse /proxies/%s: %w", name, err)
	}
	out := map[string]any{
		"name": p.Name, "type": p.Type, "is_group": len(p.All) > 0,
	}
	if p.Alive != nil {
		out["alive"] = *p.Alive
	}
	if p.UDP != nil {
		out["udp"] = *p.UDP
	}
	if p.XUDP != nil {
		out["xudp"] = *p.XUDP
	}
	if p.TFO != nil {
		out["tfo"] = *p.TFO
	}
	if p.Now != "" {
		out["now"] = p.Now
	}
	if len(p.All) > 0 {
		out["members"] = p.All
		out["member_count"] = len(p.All)
	}
	if p.ProviderName != "" {
		out["provider"] = p.ProviderName
	}
	history := []map[string]any{}
	for _, h := range p.History {
		history = append(history, map[string]any{"time": h.Time, "delay_ms": h.Delay})
	}
	out["delay_history"] = history
	if len(history) > 0 {
		out["last_delay_ms"] = history[len(history)-1]["delay_ms"]
	}

	// Config-file entry (redacted): server host stays visible,
	// credentials become placeholders. Provider-supplied nodes have
	// no static entry.
	out["config_entry_found"] = false
	if path, bin, err := s.resolveConfigTarget("core"); err == nil {
		if data, err := os.ReadFile(path); err == nil && len(data) <= configMaxBytes {
			var entry string
			if bin == "sing-box" {
				entry = findJSONOutboundEntry(string(data), name)
			} else {
				entry = findYAMLProxyEntry(string(data), name)
			}
			if entry != "" {
				redacted, _ := redactConfig(entry, "core")
				out["config_entry_found"] = true
				out["config_entry"] = truncateOutput(redacted, 8192)
				out["config_path"] = path
			}
		}
	}
	if out["config_entry_found"] == false {
		out["config_entry_note"] = "配置文件中无此节点的静态条目(多为 proxy-provider 订阅节点或策略组)"
	}
	return out, nil
}

// --- providers ---

func (s *Server) toolListProviders(ctx context.Context, _ map[string]any) (any, error) {
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	out := map[string]any{}
	var proxyErr, ruleErr error

	raw, err := s.controller.get(ctx, "/providers/proxies")
	if err != nil {
		proxyErr = err
		out["proxy_providers_error"] = err.Error()
	} else {
		var resp struct {
			Providers map[string]struct {
				Name        string `json:"name"`
				Type        string `json:"type"`
				VehicleType string `json:"vehicleType"`
				UpdatedAt   string `json:"updatedAt"`
				Proxies     []struct {
					Alive bool `json:"alive"`
				} `json:"proxies"`
				HealthCheck struct {
					Enable bool `json:"enable"`
				} `json:"healthCheck"`
			} `json:"providers"`
		}
		if err := decodeJSON(raw, &resp); err != nil {
			proxyErr = err
			out["proxy_providers_error"] = "parse /providers/proxies: " + err.Error()
		} else {
			list := []map[string]any{}
			for name, p := range resp.Providers {
				alive := 0
				for _, px := range p.Proxies {
					if px.Alive {
						alive++
					}
				}
				list = append(list, map[string]any{
					"name": name, "type": p.Type, "vehicle": p.VehicleType,
					"updated_at": p.UpdatedAt, "proxy_count": len(p.Proxies),
					"alive_count": alive, "healthcheck_enable": p.HealthCheck.Enable,
				})
			}
			sort.Slice(list, func(i, j int) bool {
				return list[i]["name"].(string) < list[j]["name"].(string)
			})
			out["proxy_providers"] = list
		}
	}

	raw, err = s.controller.get(ctx, "/providers/rules")
	if err != nil {
		ruleErr = err
		out["rule_providers_error"] = err.Error()
	} else {
		var resp struct {
			Providers map[string]struct {
				Name        string `json:"name"`
				Type        string `json:"type"`
				VehicleType string `json:"vehicleType"`
				Behavior    string `json:"behavior"`
				Format      string `json:"format"`
				RuleCount   int    `json:"ruleCount"`
				UpdatedAt   string `json:"updatedAt"`
			} `json:"providers"`
		}
		if err := decodeJSON(raw, &resp); err != nil {
			ruleErr = err
			out["rule_providers_error"] = "parse /providers/rules: " + err.Error()
		} else {
			list := []map[string]any{}
			for name, p := range resp.Providers {
				list = append(list, map[string]any{
					"name": name, "type": p.Type, "vehicle": p.VehicleType,
					"behavior": p.Behavior, "format": p.Format,
					"rule_count": p.RuleCount, "updated_at": p.UpdatedAt,
				})
			}
			sort.Slice(list, func(i, j int) bool {
				return list[i]["name"].(string) < list[j]["name"].(string)
			})
			out["rule_providers"] = list
		}
	}
	if proxyErr != nil && ruleErr != nil {
		return nil, fmt.Errorf("provider 接口不可用(当前内核可能不支持): proxies: %v; rules: %v", proxyErr, ruleErr)
	}
	out["note"] = "不返回订阅 URL。updated_at 为核心记录的最近更新时间。"
	return out, nil
}

func (s *Server) toolUpdateProvider(ctx context.Context, args map[string]any) (any, error) {
	name := argString(args, "name")
	kind := strings.ToLower(argString(args, "kind"))
	if kind == "" {
		kind = "proxy"
	}
	if name == "" {
		return nil, fmt.Errorf("name is required (provider 名, 见 list_providers)")
	}
	var path string
	switch kind {
	case "proxy":
		path = "/providers/proxies/" + escapeSegment(name)
	case "rule":
		path = "/providers/rules/" + escapeSegment(name)
	default:
		return nil, fmt.Errorf("kind must be proxy|rule")
	}
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	// Updating a provider downloads the subscription: give it a much
	// larger budget than a local probe.
	if _, err := s.controller.doTimeout(ctx, http.MethodPut, path, nil, 60*time.Second); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "name": name, "kind": kind}, nil
}

// --- get_core_memory ---

func (s *Server) toolGetCoreMemory(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	bin := st.get("bin_name", "mihomo")
	out := map[string]any{"bin_name": bin}
	if bin == "mihomo" || bin == "sing-box" {
		if raw, err := s.controller.get(ctx, "/memory"); err != nil {
			out["controller_memory_error"] = err.Error()
		} else {
			var mem struct {
				Inuse   int64 `json:"inuse"`
				OSLimit int64 `json:"oslimit"`
			}
			if decodeJSON(raw, &mem) == nil {
				out["controller_inuse_bytes"] = mem.Inuse
				out["controller_oslimit_bytes"] = mem.OSLimit
			} else {
				out["controller_memory_error"] = "controller /memory 返回了非预期内容"
			}
		}
	} else {
		out["controller_memory_note"] = "当前内核 " + bin + " 无 Clash API, 仅报进程 RSS"
	}
	// Process RSS from /proc via box.pid.
	pidData, err := os.ReadFile(filepath.Join(s.paths.runDir(), "box.pid"))
	if err != nil {
		out["process_note"] = "无 box.pid, 核心可能未运行"
		return out, nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
	if err != nil || pid <= 0 {
		out["process_note"] = "box.pid 内容不合法"
		return out, nil
	}
	if _, ok := s.corePid(); !ok {
		out["process_note"] = "核心进程不存在或 cmdline 不匹配 (pid 已失效/复用)"
		return out, nil
	}
	out["pid"] = pid
	status, err := os.ReadFile(filepath.Join(s.procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		out["process_note"] = "核心进程不存在 (pid 已失效)"
		return out, nil
	}
	for _, line := range strings.Split(string(status), "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(val))
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(key) {
		case "VmRSS":
			out["rss_bytes"] = kb * 1024
		case "VmHWM":
			out["rss_peak_bytes"] = kb * 1024
		case "VmSize":
			out["vmsize_bytes"] = kb * 1024
		}
	}
	return out, nil
}

// --- close_connections ---

func (s *Server) toolCloseConnections(ctx context.Context, args map[string]any) (any, error) {
	id := argString(args, "id")
	domain := strings.ToLower(argString(args, "domain"))
	all := argBool(args, "all", false)
	if id == "" && domain == "" && !all {
		return nil, fmt.Errorf("必须指定 id(单条) / domain(按域名过滤) / all=true(全部) 之一, 拒绝无过滤关闭")
	}
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	if id != "" {
		if _, err := s.controller.do(ctx, http.MethodDelete,
			"/connections/"+escapeSegment(id), nil); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "closed": 1, "id": id}, nil
	}
	if all {
		before := -1
		if resp, err := s.fetchConnections(ctx); err == nil {
			before = len(resp.Connections)
		}
		if _, err := s.controller.do(ctx, http.MethodDelete, "/connections", nil); err != nil {
			return nil, err
		}
		out := map[string]any{"ok": true, "all": true}
		if before >= 0 {
			out["closed"] = before
		}
		return out, nil
	}
	resp, err := s.fetchConnections(ctx)
	if err != nil {
		return nil, err
	}
	closed, failed := 0, 0
	for _, c := range resp.Connections {
		if !strings.Contains(strings.ToLower(c.Metadata.Host), domain) {
			continue
		}
		if _, err := s.controller.do(ctx, http.MethodDelete,
			"/connections/"+escapeSegment(c.ID), nil); err != nil {
			failed++
		} else {
			closed++
		}
	}
	return map[string]any{
		"ok": failed == 0, "domain": domain,
		"closed": closed, "failed": failed,
	}, nil
}

// --- tailscale peers (shared status fetch) ---

type tailscalePeer struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	Online       bool     `json:"Online"`
	LastSeen     string   `json:"LastSeen"`
	Relay        string   `json:"Relay"`
	CurAddr      string   `json:"CurAddr"`
	ExitNode     bool     `json:"ExitNode"`
	OS           string   `json:"OS"`
}

type tailscaleStatus struct {
	BackendState   string `json:"BackendState"`
	AuthURL        string `json:"AuthURL"`
	MagicDNSSuffix string `json:"MagicDNSSuffix"`
	CurrentTailnet *struct {
		Name string `json:"Name"`
	} `json:"CurrentTailnet"`
	Self *struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
		Online       bool     `json:"Online"`
	} `json:"Self"`
	Peer map[string]tailscalePeer `json:"Peer"`
}

// fetchTailscaleStatus runs `tailscale status --json` and parses only
// whitelisted fields; node keys / key material in the raw output are
// never returned to callers.
func (s *Server) fetchTailscaleStatus(ctx context.Context) (*tailscaleStatus, string, error) {
	return s.fetchTailscaleStatusTimeout(ctx, 15*time.Second)
}

func (s *Server) fetchTailscaleStatusTimeout(ctx context.Context, timeout time.Duration) (*tailscaleStatus, string, error) {
	raw, err := s.runFixed(ctx, timeout, s.paths.tailscaleBinPath(),
		"--socket="+s.paths.tailscaleSocketPath(), "status", "--json")
	if err != nil {
		return nil, truncateOutput(strings.TrimSpace(raw), 2048), err
	}
	var status tailscaleStatus
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		return nil, "tailscale status 输出无法解析: " + truncateOutput(strings.TrimSpace(raw), 2048), err
	}
	return &status, "", nil
}

func (s *Server) toolGetTailscalePeers(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	enabled := st.getBool("tailscale_enable", false)
	out := map[string]any{"enabled": enabled}
	if !enabled {
		out["note"] = "tailscale_enable 不是 true, 内置 Tailscale 未启用 (见 docs/tailscale.md)"
		return out, nil
	}
	status, errText, err := s.fetchTailscaleStatus(ctx)
	if err != nil {
		out["running"] = false
		out["error"] = errText
		return out, nil
	}
	out["running"] = true
	out["backend_state"] = status.BackendState
	peers := []map[string]any{}
	online := 0
	for _, p := range status.Peer {
		if p.Online {
			online++
		}
		entry := map[string]any{
			"hostname":  p.HostName,
			"dns_name":  strings.TrimSuffix(p.DNSName, "."),
			"ips":       p.TailscaleIPs,
			"online":    p.Online,
			"last_seen": p.LastSeen,
			"exit_node": p.ExitNode,
		}
		if p.OS != "" {
			entry["os"] = p.OS
		}
		// Connection path: direct endpoint if present, else DERP relay.
		if p.CurAddr != "" {
			entry["connection"] = "direct"
			entry["cur_addr"] = p.CurAddr
		} else if p.Relay != "" {
			entry["connection"] = "relay"
			entry["relay"] = p.Relay
		}
		peers = append(peers, entry)
	}
	sort.Slice(peers, func(i, j int) bool {
		oi, oj := peers[i]["online"].(bool), peers[j]["online"].(bool)
		if oi != oj {
			return oi
		}
		return peers[i]["hostname"].(string) < peers[j]["hostname"].(string)
	})
	total := len(peers)
	if total > 200 {
		peers = peers[:200]
	}
	out["peer_count"] = total
	out["peers_online"] = online
	out["returned"] = len(peers)
	out["peers"] = peers
	return out, nil
}

// --- cache / hot reload (write) ---

// toolClearDNSCache flushes the core's DNS and fake-ip caches via
// the clash API. Verified endpoints: mihomo documents
// POST /cache/dns/flush and POST /cache/fakeip/flush (204);
// sing-box's clash API registers POST /cache/fakeip/flush, and
// /cache/dns/flush exists in newer builds (older ones 404). Each
// cache is attempted and reported separately; partial failure is
// returned as ok=false with per-cache results, never hidden.
func (s *Server) toolClearDNSCache(ctx context.Context, args map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, err
	}
	bin := st.get("bin_name", "mihomo")
	if bin != "mihomo" && bin != "sing-box" {
		return nil, fmt.Errorf("clear_dns_cache 不支持内核 %s: 无 clash API 缓存端点 (仅 mihomo/sing-box)", bin)
	}
	caches := []struct{ name, path string }{
		{"dns", "/cache/dns/flush"},
		{"fakeip", "/cache/fakeip/flush"},
	}
	results := make([]any, 0, len(caches))
	allOK := true
	for _, cache := range caches {
		entry := map[string]any{"cache": cache.name, "endpoint": "POST " + cache.path}
		if _, err := s.controller.do(ctx, http.MethodPost, cache.path, nil); err != nil {
			entry["ok"] = false
			entry["error"] = err.Error()
			allOK = false
		} else {
			entry["ok"] = true
		}
		results = append(results, entry)
	}
	out := map[string]any{
		"ok":     allOK,
		"bin":    bin,
		"caches": results,
	}
	if bin == "sing-box" {
		out["note"] = "sing-box 的 /cache/dns/flush 为较新版本端点, 旧版会 404 并在 caches 中如实报告; fakeip flush 在未启用 cache file 时为 no-op。"
	}
	return out, nil
}

// toolReloadConfig hot-reloads the running core's config file
// without restarting the core. Only mihomo supports this:
// PUT /configs?force=true with {"path": <config path>, "payload": ""}.
// sing-box's clash API PUT /configs is a no-op (returns 204 without
// reloading), so it is reported unsupported rather than faked; use
// restart_core there. No automatic fallback to restart.
func (s *Server) toolReloadConfig(ctx context.Context, args map[string]any) (any, error) {
	path, bin, err := s.resolveConfigTarget("core")
	if err != nil {
		return nil, err
	}
	switch bin {
	case "mihomo":
		body := map[string]any{"path": path, "payload": ""}
		if _, err := s.controller.doTimeout(ctx, http.MethodPut, "/configs?force=true", body, 30*time.Second); err != nil {
			return nil, fmt.Errorf("mihomo 热重载失败 (未自动重启核心): %w。若配置路径在 mihomo 工作目录之外, 需 SAFE_PATHS 放行该目录", err)
		}
		return map[string]any{
			"ok":        true,
			"bin":       bin,
			"path":      path,
			"reloaded":  true,
			"restarted": false,
			"note":      "已通过 PUT /configs?force=true 热重载当前配置文件, 核心进程未重启。settings.ini 的变更不经此生效。",
		}, nil
	case "sing-box":
		return nil, fmt.Errorf("reload_config 不支持 sing-box: 其 clash API 的 PUT /configs 是 no-op(返回 204 但不重载), 无整份配置热重载接口。请用 restart_core 重启核心生效")
	default:
		return nil, fmt.Errorf("reload_config 不支持内核 %s: 无 clash API 热重载 (仅 mihomo)。请用 restart_core", bin)
	}
}
