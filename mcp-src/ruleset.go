package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Local RULE-SET and logic-rule evaluation for match_rule (mcp9).
//
// mihomo /rules reports RULE-SET rules as type=RuleSet (API form,
// normalized by normalizeRuleType),
// payload=<provider name>, and logic rules as type=AND|OR|NOT with
// payload=((TYPE,payload),(TYPE,payload)) (nested logic appears as
// (AND,((...),(...)))). RULE-SET contents are not in the API, so we
// resolve the provider from the core config (mihomo rule-providers /
// sing-box route.rule_set) and evaluate its local cache file:
// behavior classical|domain|ipcidr, format yaml|text|mrs (mihomo
// binary, domain/ipcidr only, see mrs.go). sing-box binary .srs is
// reported unevaluable, never guessed. Provider paths must stay
// under the box directory.

const (
	ruleSetMaxFileBytes = 8 << 20
	ruleSetMaxEntries   = 200000
	ruleSetMaxDepth     = 8
)

type ruleProviderDef struct {
	name     string
	typ      string // http|file|inline (mihomo) / remote|local (sing-box)
	behavior string // classical|domain|ipcidr (sing-box source: classical)
	format   string // yaml|text|mrs|binary|source
	path     string
	inline   []string
}

type cachedRuleSet struct {
	mtime   time.Time
	size    int64
	entries []string
}

type ruleSetResolver struct {
	srv        *Server
	bin        string
	configPath string
	providers  map[string]*ruleProviderDef
	loadErr    string
	deadline   time.Time
}

func (s *Server) newRuleSetResolver(st *Settings) *ruleSetResolver {
	bin := st.get("bin_name", "mihomo")
	r := &ruleSetResolver{
		srv:        s,
		bin:        bin,
		configPath: resolveCoreConfigPath(s.paths, st, bin),
		providers:  map[string]*ruleProviderDef{},
		deadline:   time.Now().Add(5 * time.Second),
	}
	data, err := os.ReadFile(r.configPath)
	if err != nil {
		r.loadErr = fmt.Sprintf("核心配置不可读 (%s): %v", r.configPath, err)
		return r
	}
	if len(data) > 4<<20 {
		r.loadErr = "核心配置超过 4MiB, 跳过 rule-provider 解析"
		return r
	}
	if bin == "sing-box" {
		r.parseSingboxProviders(string(data))
	} else {
		r.parseMihomoProviders(string(data))
	}
	return r
}

// parseMihomoProviders extracts rule-providers definitions with the
// same indentation approach as the dns status parser.
func (r *ruleSetResolver) parseMihomoProviders(content string) {
	lines := yamlSectionLines(content, "rule-providers")
	if len(lines) == 0 {
		return
	}
	baseIndent := lines[0].indent
	var cur *ruleProviderDef
	inPayload := false
	for _, ln := range lines {
		if ln.indent == baseIndent {
			key, val, ok := strings.Cut(ln.text, ":")
			if !ok || strings.TrimSpace(val) != "" {
				cur = nil
				continue
			}
			name := strings.Trim(strings.TrimSpace(key), `"'`)
			cur = &ruleProviderDef{name: name, format: "yaml"}
			r.providers[name] = cur
			inPayload = false
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(ln.text, "-") {
			if inPayload {
				item := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
				cur.inline = append(cur.inline, strings.Trim(item, `"'`))
			}
			continue
		}
		key, val, ok := strings.Cut(ln.text, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		inPayload = false
		switch key {
		case "type":
			cur.typ = strings.ToLower(val)
		case "behavior":
			cur.behavior = strings.ToLower(val)
		case "format":
			cur.format = strings.ToLower(val)
		case "path":
			cur.path = val
		case "payload":
			inPayload = true
			if strings.HasPrefix(val, "[") {
				inner := strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
				for _, it := range strings.Split(inner, ",") {
					if it = strings.Trim(strings.TrimSpace(it), `"'`); it != "" {
						cur.inline = append(cur.inline, it)
					}
				}
				inPayload = false
			}
		}
	}
}

// parseSingboxProviders extracts route.rule_set definitions. Only
// local source-format sets can be evaluated; remote/binary (.srs)
// sets live in sing-box's cache database and stay unevaluable.
func (r *ruleSetResolver) parseSingboxProviders(content string) {
	var cfg struct {
		Route *struct {
			RuleSet []struct {
				Type   string `json:"type"`
				Tag    string `json:"tag"`
				Format string `json:"format"`
				Path   string `json:"path"`
			} `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(content), &cfg); err != nil || cfg.Route == nil {
		if err != nil {
			r.loadErr = "sing-box 配置 JSON 无法解析: " + err.Error()
		}
		return
	}
	for _, rs := range cfg.Route.RuleSet {
		if rs.Tag == "" {
			continue
		}
		r.providers[rs.Tag] = &ruleProviderDef{
			name: rs.Tag, typ: strings.ToLower(rs.Type),
			behavior: "classical", format: strings.ToLower(rs.Format),
			path: rs.Path,
		}
	}
}

// resolveProviderPath maps a provider path to an absolute path that
// must stay inside the box directory (symlinks resolved when the
// file exists).
func (r *ruleSetResolver) resolveProviderPath(def *ruleProviderDef) (string, error) {
	p := strings.TrimSpace(def.path)
	if p == "" {
		// mihomo default cache location when path is omitted.
		p = filepath.Join("rules", def.name)
	}
	if !filepath.IsAbs(p) {
		// Relative to the config directory, which is also the
		// core home dir (box.service starts mihomo -d / sing-box
		// -D ${box_dir}/${bin_name}); device-verified cache files
		// land at ./rules/*.mrs under it.
		p = filepath.Join(filepath.Dir(r.configPath), p)
	}
	p = filepath.Clean(p)
	boxDir := filepath.Clean(r.srv.paths.BoxDir)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
		if resolvedBox, err := filepath.EvalSymlinks(boxDir); err == nil {
			boxDir = resolvedBox
		}
	}
	rel, err := filepath.Rel(boxDir, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("provider 路径 %s 不在 box 目录 %s 下, 拒绝读取", p, boxDir)
	}
	return p, nil
}

// loadEntries returns the provider's entries, using the mtime/size
// cache on the Server.
func (r *ruleSetResolver) loadEntries(def *ruleProviderDef) ([]string, error) {
	if def.typ == "inline" {
		if len(def.inline) > ruleSetMaxEntries {
			return nil, fmt.Errorf("inline 条目 %d 超过上限 %d", len(def.inline), ruleSetMaxEntries)
		}
		return def.inline, nil
	}
	path, err := r.resolveProviderPath(def)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("provider 缓存文件不存在 (%s), 核心可能尚未下载", path)
	}
	if fi.Size() > ruleSetMaxFileBytes {
		return nil, fmt.Errorf("provider 文件 %d 字节超过上限 %d, 跳过本地求值", fi.Size(), ruleSetMaxFileBytes)
	}
	r.srv.ruleSetMu.Lock()
	if r.srv.ruleSetCache == nil {
		r.srv.ruleSetCache = map[string]cachedRuleSet{}
	}
	cached, ok := r.srv.ruleSetCache[path]
	r.srv.ruleSetMu.Unlock()
	if ok && cached.size == fi.Size() && cached.mtime.Equal(fi.ModTime()) {
		return cached.entries, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 provider 文件失败: %w", err)
	}
	var entries []string
	if r.bin == "sing-box" {
		entries, err = parseSingboxSourceRuleSet(data)
	} else if def.format == "mrs" {
		entries, err = parseMrsEntries(data, def.behavior)
	} else {
		entries, err = parseRuleSetEntries(string(data), def.format)
	}
	if err != nil {
		return nil, err
	}
	if len(entries) > ruleSetMaxEntries {
		return nil, fmt.Errorf("provider 条目 %d 超过上限 %d, 跳过本地求值", len(entries), ruleSetMaxEntries)
	}
	r.srv.ruleSetMu.Lock()
	r.srv.ruleSetCache[path] = cachedRuleSet{mtime: fi.ModTime(), size: fi.Size(), entries: entries}
	r.srv.ruleSetMu.Unlock()
	return entries, nil
}

// parseRuleSetEntries parses yaml (payload: list, or a bare top-level
// list) and text (one entry per line, full-line # and // comments).
func parseRuleSetEntries(content, format string) ([]string, error) {
	var entries []string
	switch format {
	case "", "yaml":
		inPayload := false
		sawPayload := false
		for _, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if !strings.HasPrefix(trimmed, "-") {
				key, val, ok := strings.Cut(trimmed, ":")
				if ok && strings.TrimSpace(key) == "payload" {
					sawPayload = true
					inPayload = true
					val = strings.TrimSpace(val)
					if strings.HasPrefix(val, "[") {
						inner := strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
						for _, it := range strings.Split(inner, ",") {
							if it = strings.Trim(strings.TrimSpace(it), `"'`); it != "" {
								entries = append(entries, it)
							}
						}
						inPayload = false
					}
					continue
				}
				inPayload = false
				continue
			}
			item := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), `"'`)
			if item == "" {
				continue
			}
			if inPayload || !sawPayload {
				entries = append(entries, item)
			}
		}
		if !sawPayload && len(entries) == 0 {
			return nil, fmt.Errorf("yaml provider 文件无 payload 列表")
		}
		return entries, nil
	case "text":
		for _, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			entries = append(entries, trimmed)
		}
		return entries, nil
	default:
		return nil, fmt.Errorf("format=%s 不支持本地解析", format)
	}
}

// parseSingboxSourceRuleSet converts a sing-box source rule-set JSON
// ({version, rules:[{domain:[], domain_suffix:[], ip_cidr:[], ...}]})
// into classical entries.
func parseSingboxSourceRuleSet(data []byte) ([]string, error) {
	var doc struct {
		Rules []map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("sing-box source rule-set JSON 无法解析: %w", err)
	}
	fieldTypes := map[string]string{
		"domain": "DOMAIN", "domain_suffix": "DOMAIN-SUFFIX",
		"domain_keyword": "DOMAIN-KEYWORD", "domain_regex": "DOMAIN-REGEX",
		"ip_cidr": "IP-CIDR", "source_ip_cidr": "SRC-IP-CIDR",
		"process_name": "PROCESS-NAME", "process_path": "PROCESS-PATH",
	}
	var entries []string
	for _, rule := range doc.Rules {
		for field, typ := range fieldTypes {
			raw, ok := rule[field]
			if !ok {
				continue
			}
			var list []string
			if err := json.Unmarshal(raw, &list); err != nil {
				var single string
				if err := json.Unmarshal(raw, &single); err == nil && single != "" {
					list = []string{single}
				}
			}
			for _, v := range list {
				entries = append(entries, typ+","+v)
			}
		}
		for _, field := range []string{"port", "source_port"} {
			raw, ok := rule[field]
			if !ok {
				continue
			}
			typ := "DST-PORT"
			if field == "source_port" {
				typ = "SRC-PORT"
			}
			var list []int
			if err := json.Unmarshal(raw, &list); err == nil {
				for _, p := range list {
					entries = append(entries, fmt.Sprintf("%s,%d", typ, p))
				}
			}
		}
	}
	return entries, nil
}

// evalRuleSet evaluates RULE-SET,<name> against the local provider.
func (r *ruleSetResolver) evalRuleSet(name string, in matchInput, depth int) (string, string) {
	if r == nil {
		return "unevaluable", "RULE-SET " + name + " 无本地 provider 解析器"
	}
	if r.loadErr != "" {
		return "unevaluable", "RULE-SET " + name + " 无法本地求值: " + r.loadErr
	}
	def, ok := r.providers[name]
	if !ok {
		return "unevaluable", fmt.Sprintf("RULE-SET %s 未在核心配置的 rule-providers/route.rule_set 中找到", name)
	}
	if def.format == "binary" {
		return "unevaluable", fmt.Sprintf("RULE-SET %s format=%s 为二进制规则集, 本地无法求值", name, def.format)
	}
	if r.bin == "sing-box" && def.typ != "local" {
		return "unevaluable", fmt.Sprintf("RULE-SET %s 为 sing-box %s rule_set, 内容在核心缓存库中, 本地无法求值", name, def.typ)
	}
	entries, err := r.loadEntries(def)
	if err != nil {
		return "unevaluable", "RULE-SET " + name + ": " + err.Error()
	}
	switch def.behavior {
	case "domain":
		return evalDomainEntries(name, entries, in)
	case "ipcidr":
		return evalIPCIDREntries(name, entries, in)
	case "classical", "":
		return r.evalClassicalEntries(name, entries, in, depth)
	default:
		return "unevaluable", fmt.Sprintf("RULE-SET %s behavior=%s 不支持本地求值", name, def.behavior)
	}
}

func evalDomainEntries(name string, entries []string, in matchInput) (string, string) {
	if in.domain == "" {
		return "nomatch", ""
	}
	valid := 0
	for _, e := range entries {
		pattern := strings.ToLower(strings.TrimSpace(e))
		if pattern == "" {
			continue
		}
		valid++
		switch {
		case strings.HasPrefix(pattern, "+."):
			suffix := pattern[2:]
			if in.domain == suffix || strings.HasSuffix(in.domain, "."+suffix) {
				return "match", fmt.Sprintf("RULE-SET %s 条目 %s 命中", name, e)
			}
		case strings.HasPrefix(pattern, "*."):
			// Single-label wildcard.
			suffix := pattern[1:] // ".example.com"
			if strings.HasSuffix(in.domain, suffix) {
				label := strings.TrimSuffix(in.domain, suffix)
				if label != "" && !strings.Contains(label, ".") {
					return "match", fmt.Sprintf("RULE-SET %s 条目 %s 命中", name, e)
				}
			}
		case strings.HasPrefix(pattern, "."):
			if strings.HasSuffix(in.domain, pattern) {
				return "match", fmt.Sprintf("RULE-SET %s 条目 %s 命中", name, e)
			}
		default:
			if in.domain == pattern {
				return "match", fmt.Sprintf("RULE-SET %s 条目 %s 命中", name, e)
			}
		}
	}
	if valid == 0 {
		return "unevaluable", "RULE-SET " + name + " 无有效 domain 条目"
	}
	return "nomatch", ""
}

func evalIPCIDREntries(name string, entries []string, in matchInput) (string, string) {
	cands := in.candidateIPs()
	if len(cands) == 0 {
		return "unevaluable", "RULE-SET " + name + " 为 ipcidr 集合, " + in.noIPReason()
	}
	valid := 0
	for _, e := range entries {
		entry := strings.TrimSpace(e)
		if entry == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			valid++
			for _, c := range cands {
				if network.Contains(c) {
					return "match", fmt.Sprintf("RULE-SET %s 条目 %s 命中 (IP %s)", name, e, c)
				}
			}
			continue
		}
		if pip := net.ParseIP(entry); pip != nil {
			valid++
			for _, c := range cands {
				if pip.Equal(c) {
					return "match", fmt.Sprintf("RULE-SET %s 条目 %s 命中 (IP %s)", name, e, c)
				}
			}
		}
	}
	if valid == 0 {
		return "unevaluable", "RULE-SET " + name + " 无有效 ipcidr 条目"
	}
	return "nomatch", ""
}

// evalClassicalEntries ORs classical sub-rules with Kleene logic:
// any match wins, else any unevaluable makes the set unevaluable.
func (r *ruleSetResolver) evalClassicalEntries(name string, entries []string, in matchInput, depth int) (string, string) {
	unevaluableReason := ""
	for i, e := range entries {
		if i%4096 == 4095 && time.Now().After(r.deadline) {
			return "unevaluable", "RULE-SET " + name + " 本地求值超时 (条目过多)"
		}
		sub, ok := parseClassicalEntry(e)
		if !ok {
			if unevaluableReason == "" {
				unevaluableReason = "条目无法解析: " + e
			}
			continue
		}
		if normalizeRuleType(sub.Type) == "RULE-SET" {
			// mihomo forbids nested RULE-SET in classical providers.
			if unevaluableReason == "" {
				unevaluableReason = "classical 条目含嵌套 RULE-SET, 不求值"
			}
			continue
		}
		verdict, reason := evalRuleWith(sub, in, r, depth+1)
		switch verdict {
		case "match":
			return "match", fmt.Sprintf("RULE-SET %s 条目 %s 命中", name, e)
		case "unevaluable":
			if unevaluableReason == "" {
				unevaluableReason = reason
			}
		}
	}
	if unevaluableReason != "" {
		return "unevaluable", "RULE-SET " + name + " 部分条目无法求值: " + unevaluableReason
	}
	return "nomatch", ""
}

// parseClassicalEntry splits "TYPE,payload[,no-resolve]". Payloads
// containing commas (regex, logic) keep the remainder intact.
func parseClassicalEntry(entry string) (ruleEntry, bool) {
	typ, rest, ok := strings.Cut(strings.TrimSpace(entry), ",")
	if !ok || strings.TrimSpace(typ) == "" {
		return ruleEntry{}, false
	}
	typ = normalizeRuleType(typ)
	payload := strings.TrimSpace(rest)
	for _, suffix := range []string{",no-resolve", ",src"} {
		payload = strings.TrimSuffix(payload, suffix)
	}
	if typ != "DOMAIN-REGEX" && typ != "AND" && typ != "OR" && typ != "NOT" {
		if head, _, found := strings.Cut(payload, ","); found {
			payload = strings.TrimSpace(head)
		}
	}
	return ruleEntry{Type: typ, Payload: payload}, true
}

// --- logic rules (AND/OR/NOT) ---

// splitLogicSubrules splits a logic payload like
// "((DOMAIN,a.com),(DST-PORT,443))" into ["DOMAIN,a.com","DST-PORT,443"].
// Nested logic stays intact: "(AND,((DOMAIN,a.com),(NETWORK,TCP)))".
func splitLogicSubrules(payload string) ([]string, bool) {
	p := strings.TrimSpace(payload)
	if !strings.HasPrefix(p, "(") || !strings.HasSuffix(p, ")") {
		return nil, false
	}
	inner := strings.TrimSpace(p[1 : len(p)-1])
	var subs []string
	depth := 0
	start := -1
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, false
			}
			if depth == 0 && start >= 0 {
				subs = append(subs, strings.TrimSpace(inner[start+1:i]))
				start = -1
			}
		}
	}
	if depth != 0 || len(subs) == 0 {
		return nil, false
	}
	return subs, true
}

// evalLogicRule evaluates AND/OR/NOT with Kleene three-valued logic.
func evalLogicRule(typ, payload string, in matchInput, r *ruleSetResolver, depth int) (string, string) {
	subs, ok := splitLogicSubrules(payload)
	if !ok {
		return "unevaluable", typ + " payload 格式无法解析: " + payload
	}
	if typ == "NOT" && len(subs) != 1 {
		return "unevaluable", fmt.Sprintf("NOT 应恰有一个子规则, 实际 %d 个", len(subs))
	}
	verdicts := make([]string, 0, len(subs))
	reasons := make([]string, 0, len(subs))
	for _, sub := range subs {
		negate := false
		if strings.HasPrefix(sub, "!") {
			negate = true
			sub = strings.TrimSpace(sub[1:])
			if strings.HasPrefix(sub, "(") {
				inner, ok := splitLogicSubrules(sub)
				if !ok || len(inner) != 1 {
					return "unevaluable", typ + " 子规则格式无法解析: " + sub
				}
				sub = inner[0]
			}
		}
		entry, ok := parseClassicalEntry(sub)
		if !ok {
			verdicts = append(verdicts, "unevaluable")
			reasons = append(reasons, "子规则无法解析: "+sub)
			continue
		}
		v, reason := evalRuleWith(entry, in, r, depth+1)
		if negate {
			switch v {
			case "match":
				v = "nomatch"
			case "nomatch":
				v = "match"
			}
		}
		verdicts = append(verdicts, v)
		reasons = append(reasons, reason)
	}
	hasMatch, hasNomatch, hasUnevaluable := false, false, false
	firstUnevaluable := ""
	for i, v := range verdicts {
		switch v {
		case "match":
			hasMatch = true
		case "nomatch":
			hasNomatch = true
		default:
			hasUnevaluable = true
			if firstUnevaluable == "" {
				firstUnevaluable = reasons[i]
			}
		}
	}
	switch typ {
	case "AND":
		if hasNomatch {
			return "nomatch", ""
		}
		if hasUnevaluable {
			return "unevaluable", "AND 子规则无法求值: " + firstUnevaluable
		}
		return "match", "AND 全部子规则命中"
	case "OR":
		if hasMatch {
			return "match", "OR 至少一个子规则命中"
		}
		if hasUnevaluable {
			return "unevaluable", "OR 子规则无法求值: " + firstUnevaluable
		}
		return "nomatch", ""
	case "NOT":
		switch verdicts[0] {
		case "match":
			return "nomatch", ""
		case "nomatch":
			return "match", "NOT 子规则未命中"
		default:
			return "unevaluable", "NOT 子规则无法求值: " + firstUnevaluable
		}
	}
	return "unevaluable", typ + " 不支持"
}

// evalRuleWith is evalRule plus RULE-SET/logic resolution.
func evalRuleWith(r ruleEntry, in matchInput, resolver *ruleSetResolver, depth int) (string, string) {
	if depth > ruleSetMaxDepth {
		return "unevaluable", "规则嵌套过深"
	}
	typ := normalizeRuleType(r.Type)
	payload := strings.TrimSpace(r.Payload)
	for _, suffix := range []string{",no-resolve", ",src"} {
		payload = strings.TrimSuffix(payload, suffix)
	}
	switch typ {
	case "RULE-SET":
		return resolver.evalRuleSet(payload, in, depth)
	case "AND", "OR", "NOT":
		return evalLogicRule(typ, payload, in, resolver, depth)
	default:
		return evalBasicRule(r, in)
	}
}
