package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Full config file read/write (get_config_file / update_config_file /
// list_config_backups / restore_config_backup), QX-style: an AI client
// can read and edit the whole core config or settings.ini over MCP.
//
// Safety model:
//   - Reads default to redacted: secret/password/uuid/token values and
//     subscription URL credentials are replaced with stable placeholders
//     (__MIHOMO_REDACTED_n__, numbered by order of appearance). The mapping
//     never leaves the device.
//   - Writes are gated by mcp_allow_write plus the config-level
//     mcp_allow_config_write permission (enforced in callTool;
//     raw unredacted reads need the same config-level permission),
//     serialized by writeMu, and audited without content. Placeholders
//     in submitted content are restored server-side from the current
//     file, so an AI can edit the redacted text end-to-end without
//     secrets ever leaving the phone or being clobbered. An unknown or
//     stale placeholder rejects the write.
//   - New content is validated before it replaces anything (core binary
//     check where available), the old file is backed up under
//     run/config-backups/ (last 10 per target), and the replace is an
//     atomic rename preserving mode/owner. With reload=true a core that
//     fails to come back up triggers automatic rollback to the backup.

const (
	configMaxBytes    = 2 << 20 // 2 MiB cap for read and write
	configBackupsKeep = 10
)

// coreUpTimeout bounds the post-reload wait for the core to come back
// up before rolling back. A var so tests can shorten it.
var coreUpTimeout = 10 * time.Second

func (p Paths) configBackupDir() string {
	return filepath.Join(p.runDir(), "config-backups")
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func argBool(args map[string]any, key string, def bool) bool {
	if v, ok := args[key].(bool); ok {
		return v
	}
	return def
}

// resolveConfigTarget maps target ("core"|"settings") to a file path.
// The core path is the mihomo config from settings.ini
// (mihomo_config/name_mihomo_config), the same resolution the
// controller derivation uses. A non-mihomo bin_name refuses the core
// target explicitly (only mihomo is supported); the settings target
// stays available so bin_name can be corrected.
func (s *Server) resolveConfigTarget(target string) (path, bin string, err error) {
	switch target {
	case "", "core":
		st, err := s.settings()
		if err != nil {
			return "", "", fmt.Errorf("read settings.ini: %w", err)
		}
		bin = st.get("bin_name", "mihomo")
		if err := requireMihomoBin(bin); err != nil {
			return "", "", err
		}
		path = resolveCoreConfigPath(s.paths, st)
		// The config must live under the mihomo directory; a settings.ini
		// pointing elsewhere is not something MCP should read/write.
		if rel, rerr := filepath.Rel(s.paths.MihomoDir, path); rerr != nil ||
			rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", "", fmt.Errorf("核心配置路径 %s 不在 %s 下, 拒绝通过 MCP 读写", path, s.paths.MihomoDir)
		}
		return path, bin, nil
	case "settings":
		return s.paths.settingsPath(), "", nil
	default:
		return "", "", fmt.Errorf("target must be core|settings")
	}
}

func normalizeTarget(target string) string {
	if target == "" {
		return "core"
	}
	return target
}

// --- redaction with placeholders ---

// Legacy __BOX_REDACTED_n__ placeholders (pre-rename reads) are still
// recognised on restore; new redactions always emit __MIHOMO_REDACTED_n__.
var placeholderRe = regexp.MustCompile(`__(?:MIHOMO|BOX)_REDACTED_(\d+)__`)

func placeholderName(n int) string {
	return fmt.Sprintf("__MIHOMO_REDACTED_%d__", n)
}

// Sensitive key names in core configs (YAML `password: x`, JSON
// `"password": "x"`, camelCase `privateKey`). The key may carry
// prefixes/suffixes (obfs-password, client-secret, ...).
const coreSensitiveKey = `[A-Za-z0-9_-]*(?:secret|password|passwd|uuid|token|auth[-_]?key|api[-_]?key|private[-_]?key|psk|credential|short[-_]?id|auth)[A-Za-z0-9_-]*`

// settings.ini keys are broader: anything token/secret/key/password/
// auth/subscription shaped.
const settingsSensitiveKey = `[A-Za-z0-9_-]*(?:token|secret|key|password|passwd|auth|subscription)[A-Za-z0-9_-]*`

var (
	// key [: =] value, value quoted or bare. Groups: 1=key,
	// 2=double-quoted inner, 3=single-quoted inner, 4=bare.
	coreKVRe = regexp.MustCompile(`(?i)(?:^|[\s{,\-])"?(` + coreSensitiveKey + `)"?\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^\s,\]}#]+))`)
	// settings assignment at line start; value may be an array of
	// quoted strings (subscription URLs) handled by the URL pattern,
	// here we mask a plain quoted/bare value.
	settingsKVRe = regexp.MustCompile(`(?im)^[ \t]*(` + settingsSensitiveKey + `)[ \t]*=[ \t]*(?:"([^"]*)"|'([^']*)'|([^\s#]+))`)
	// url: <value> / "url": "<value>" — provider/subscription URLs get
	// path+query+userinfo masked even without a query string.
	urlKVRe = regexp.MustCompile(`(?i)(?:^|[\s{,\-])"?(?:url|uri)"?\s*[:=]\s*(?:"(https?://[^"]*)"|'(https?://[^']*)'|(https?://[^\s,\]}#]+))`)
	// Any URL with userinfo or a query string.
	urlRe = regexp.MustCompile(`https?://[^\s"'\)\]}]+`)
	// Bare UUIDs (proxy node ids).
	uuidRe = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	// Well-known token formats and bearer credentials.
	knownTokenRe = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|tskey-[a-z]+-[A-Za-z0-9\-]+)\b`)
	bearerRe     = regexp.MustCompile(`(?i)authorization\s*:\s*bearer\s+([^\s"']+)`)
	pemKeyRe     = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----`)
)

type redactSpan struct {
	start, end int
	original   string
}

// maskableValue reports whether a captured value should be masked:
// skip empties, booleans/null, shell variable references and values
// that are already placeholders.
func maskableValue(v string) bool {
	if v == "" || placeholderRe.MatchString(v) {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "null", "~", "none":
		return false
	}
	if strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") {
		return false
	}
	return true
}

// urlMaskSpan returns the span of a URL that must be hidden: userinfo,
// path and query, keeping scheme://host[:port] visible. With forcePath
// (url: values) the path is masked even without query/userinfo.
// Returns ok=false when nothing needs masking.
func urlMaskSpan(raw string, forcePath bool) (relStart int, masked string, ok bool) {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return 0, "", false
	}
	rest := raw[schemeEnd+3:]
	// authority ends at first / ? #
	authEnd := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			authEnd = i
			break
		}
	}
	authority, tail := rest[:authEnd], rest[authEnd:]
	userinfo := strings.LastIndex(authority, "@")
	hasQuery := strings.Contains(tail, "?")
	// forcePath (url: values): mask a long path even without query —
	// subscription links often carry the token in the path — but keep
	// short well-known paths (health-check /generate_204) readable.
	if userinfo < 0 && !hasQuery && !(forcePath && len(tail) > 24) {
		return 0, "", false
	}
	host := authority
	if userinfo >= 0 {
		host = authority[userinfo+1:]
	}
	// Keep scheme://host/ visible; mask everything after the slash
	// (plus userinfo, which sits before the host and is masked by
	// replacing from just after "://" when present).
	if userinfo >= 0 {
		// Mask "userinfo@host/path?query" minus host: replace the
		// whole authority+tail with placeholder@host form is not
		// restorable by simple substitution, so mask from after
		// "://" up to the end and let the placeholder stand for
		// "userinfo@host/path?query". Host visibility is lost only
		// for userinfo URLs.
		return schemeEnd + 3, rest, true
	}
	_ = host
	if strings.HasPrefix(tail, "/") {
		if len(tail) == 1 && !hasQuery {
			return 0, "", false
		}
		return schemeEnd + 3 + authEnd + 1, tail[1:], true
	}
	// tail starts with ? or #
	return schemeEnd + 3 + authEnd, tail, true
}

// redactConfig replaces sensitive values with __MIHOMO_REDACTED_n__
// placeholders numbered by order of appearance, and returns the
// placeholder -> original mapping (device-side only).
func redactConfig(content, target string) (string, map[string]string) {
	var spans []redactSpan
	add := func(start, end int, original string) {
		if start < end && maskableValue(original) {
			spans = append(spans, redactSpan{start, end, original})
		}
	}
	kvRe := coreKVRe
	if target == "settings" {
		kvRe = settingsKVRe
	}
	for _, m := range kvRe.FindAllStringSubmatchIndex(content, -1) {
		// value groups are 2,3,4 (index pairs 4..9)
		for g := 2; g <= 4; g++ {
			if m[2*g] >= 0 {
				add(m[2*g], m[2*g+1], content[m[2*g]:m[2*g+1]])
				break
			}
		}
	}
	for _, m := range urlKVRe.FindAllStringSubmatchIndex(content, -1) {
		for g := 1; g <= 3; g++ {
			if m[2*g] >= 0 {
				raw := content[m[2*g]:m[2*g+1]]
				if rel, masked, ok := urlMaskSpan(raw, true); ok {
					add(m[2*g]+rel, m[2*g]+rel+len(masked), masked)
				}
				break
			}
		}
	}
	for _, m := range urlRe.FindAllStringIndex(content, -1) {
		raw := content[m[0]:m[1]]
		if rel, masked, ok := urlMaskSpan(raw, false); ok {
			add(m[0]+rel, m[0]+rel+len(masked), masked)
		}
	}
	for _, re := range []*regexp.Regexp{uuidRe, knownTokenRe, pemKeyRe} {
		for _, m := range re.FindAllStringIndex(content, -1) {
			add(m[0], m[1], content[m[0]:m[1]])
		}
	}
	for _, m := range bearerRe.FindAllStringSubmatchIndex(content, -1) {
		add(m[2], m[3], content[m[2]:m[3]])
	}

	// Order by appearance; on overlap the earlier (then longer) span
	// wins, so e.g. a UUID inside a masked URL path is not double-masked.
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	mapping := map[string]string{}
	var b strings.Builder
	pos, n := 0, 0
	for _, sp := range spans {
		if sp.start < pos {
			continue // overlapped by an earlier span
		}
		n++
		name := placeholderName(n)
		mapping[name] = sp.original
		b.WriteString(content[pos:sp.start])
		b.WriteString(name)
		pos = sp.end
	}
	b.WriteString(content[pos:])
	return b.String(), mapping
}

// restorePlaceholders substitutes placeholders in submitted content
// with originals from the current file's mapping. Unknown placeholders
// are an error (stale redaction or invented placeholder): no write.
func restorePlaceholders(content string, mapping map[string]string) (string, int, error) {
	restored := 0
	var unknown []string
	out := placeholderRe.ReplaceAllStringFunc(content, func(ph string) string {
		// Legacy pre-rename placeholder: look up by the new name.
		key := strings.Replace(ph, "__BOX_REDACTED_", "__MIHOMO_REDACTED_", 1)
		if orig, ok := mapping[key]; ok {
			restored++
			return orig
		}
		unknown = append(unknown, ph)
		return ph
	})
	if len(unknown) > 0 {
		return "", 0, fmt.Errorf("提交内容含未知占位符 %s: 与当前文件脱敏结果不匹配(文件可能已被改动), 请重新 get_config_file 后再改", strings.Join(unknown, ", "))
	}
	return out, restored, nil
}

// --- tools ---

func (s *Server) toolGetConfigFile(_ context.Context, args map[string]any) (any, error) {
	target := normalizeTarget(argString(args, "target"))
	redact := argBool(args, "redact", true)
	if !redact && !s.cfgSnapshot().AllowConfigWrite {
		// Raw content carries secrets/subscription links, so it is
		// a config-level permission, not a plain read.
		return nil, fmt.Errorf("redact=false 原文读已禁用: 需要配置写权限 (mcp_allow_write=\"true\" 且 mcp_allow_config_write 不是 \"false\"); 脱敏读 (redact=true) 不受影响。改 settings.ini 后下次请求即生效 (热重读, 无需重启 MCP)")
	}
	path, bin, err := s.resolveConfigTarget(target)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat config %s: %w", path, err)
	}
	if fi.Size() > configMaxBytes {
		return nil, fmt.Errorf("配置文件 %s 大小 %d 字节超过上限 %d, 拒绝通过 MCP 读取", path, fi.Size(), configMaxBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	out := map[string]any{
		"target":   target,
		"path":     path,
		"size":     len(data),
		"sha256":   sha256Hex(data),
		"mtime":    fi.ModTime().Format(time.RFC3339),
		"redacted": redact,
	}
	if bin != "" {
		out["bin_name"] = bin
	}
	if redact {
		text, mapping := redactConfig(string(data), target)
		out["content"] = text
		out["redacted_count"] = len(mapping)
		out["note"] = "敏感值已替换为 __MIHOMO_REDACTED_n__ 占位符。编辑后用 update_config_file 回传时保留占位符原样, 服务端会从当前文件恢复原值; 不要改动或编造占位符。redact=false 可读原文(会记审计)。"
	} else {
		out["content"] = string(data)
		out["redacted_count"] = 0
		// Raw reads expose subscription links/secrets to the client;
		// audit the event (never the content).
		s.auditLine(fmt.Sprintf("%s config-raw-read target=%s path=%s size=%d sha256=%s",
			time.Now().Format(time.RFC3339), target, path, len(data), sha256Hex(data)))
	}
	return out, nil
}

var sha256HexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func (s *Server) toolUpdateConfigFile(ctx context.Context, args map[string]any) (any, error) {
	target := normalizeTarget(argString(args, "target"))
	content, ok := args["content"].(string) // raw, never TrimSpace
	if !ok {
		return nil, fmt.Errorf("content is required (string)")
	}
	opts := configWriteOptions{reload: argBool(args, "reload", false)}
	if raw, present := args["dry_run"]; present {
		dry, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("dry_run must be a boolean")
		}
		opts.dryRun = dry
	}
	if raw, present := args["expected_sha256"]; present {
		expected, ok := raw.(string)
		if !ok || !sha256HexRe.MatchString(strings.TrimSpace(expected)) {
			return nil, fmt.Errorf("expected_sha256 格式错误: 应为 get_config_file 返回的 64 位十六进制 sha256")
		}
		opts.expectedSHA = strings.ToLower(strings.TrimSpace(expected))
		opts.expectedSet = true
	}
	path, bin, err := s.resolveConfigTarget(target)
	if err != nil {
		return nil, err
	}
	if len(content) > configMaxBytes {
		return nil, fmt.Errorf("提交内容 %d 字节超过上限 %d, 拒绝写入", len(content), configMaxBytes)
	}
	// Placeholder restore against the current file.
	restoredCount := 0
	if placeholderRe.MatchString(content) {
		current, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("提交内容含占位符但当前文件不可读: %w", err)
		}
		_, mapping := redactConfig(string(current), target)
		content, restoredCount, err = restorePlaceholders(content, mapping)
		if err != nil {
			return nil, err
		}
	}
	// Permission-restore exception (mcp24): callTool lets
	// update_config_file past the config-write gate so a device
	// with allow_write=true, config_write=false can restore the
	// permission over MCP instead of needing a manual edit.
	// Enforced here, after placeholder restore, so placeholders
	// never count as a diff: target must be settings and the new
	// content may differ from the current file only in
	// mcp_allow_config_write assignment lines (add/remove/change).
	// dry_run follows the same rule. Core stays refused.
	permissionRestore := false
	if !s.cfgSnapshot().AllowConfigWrite {
		if target != "settings" {
			return nil, fmt.Errorf("config write is disabled: mcp_allow_config_write=\"false\" in settings.ini refuses whole-config writes (target=%s); only target=settings changing solely the mcp_allow_config_write line is allowed, to restore the permission", target)
		}
		current, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("config write is disabled (mcp_allow_config_write=\"false\") and current settings.ini is unreadable, cannot verify a permission-only change: %w", err)
		}
		if !onlyConfigWriteKeyDiff(string(current), content) {
			return nil, fmt.Errorf("config write is disabled: mcp_allow_config_write=\"false\" in settings.ini refuses whole-config writes; the submitted settings differ beyond the mcp_allow_config_write line, so this is not a permission-only restore. Submit content identical to the current file except that one line (or edit settings.ini / use the WebUI toggle)")
		}
		permissionRestore = true
	}
	// reload=true restarts the core: only mihomo may be (re)started.
	// A settings write that leaves bin_name non-mihomo is refused with
	// reload (retry without reload, or fix bin_name in the same write);
	// dry_run never restarts, so it stays a pure preview.
	if target == "settings" && opts.reload && !opts.dryRun {
		if err := requireMihomoBin(parseSettings(content).get("bin_name", "mihomo")); err != nil {
			return nil, fmt.Errorf("%w; reload=true 会重启核心, 未写入 (可去掉 reload 重试)", err)
		}
	}
	result, err := s.writeConfigFileOpts(ctx, target, path, bin, []byte(content), opts)
	if result != nil {
		result["placeholders_restored"] = restoredCount
		if permissionRestore {
			result["permission_restore"] = true
		}
	}
	return result, err
}

// configWriteKeyLineRe matches a strict mcp_allow_config_write
// assignment line (quoted or bare value, optional trailing
// comment). Anything else on the line (e.g. "; rm ...") does not
// match, so shell commands cannot hide on the exempted line.
var configWriteKeyLineRe = regexp.MustCompile(`^\s*mcp_allow_config_write\s*=\s*("[^"]*"|'[^']*'|[^\s;#]+)?\s*(#.*)?$`)

// onlyConfigWriteKeyDiff reports whether newText differs from
// oldText only in mcp_allow_config_write assignment lines:
// removing those lines from both must leave byte-identical text.
func onlyConfigWriteKeyDiff(oldText, newText string) bool {
	strip := func(text string) string {
		var b strings.Builder
		for _, line := range strings.SplitAfter(text, "\n") {
			if configWriteKeyLineRe.MatchString(strings.TrimRight(line, "\r\n")) {
				continue
			}
			b.WriteString(line)
		}
		return b.String()
	}
	return strip(oldText) == strip(newText)
}

var backupNameRe = regexp.MustCompile(`^(core|settings)-(\d{8}-\d{6})(?:-(\d+))?$`)

func (s *Server) listBackups(target string) ([]map[string]any, error) {
	dir := s.paths.configBackupDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []map[string]any{}, nil
		}
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range entries {
		m := backupNameRe.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		if target != "" && m[1] != target {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		seq := 0
		if m[3] != "" {
			seq, _ = strconv.Atoi(m[3])
		}
		entry := map[string]any{
			"name":   e.Name(),
			"target": m[1],
			"size":   fi.Size(),
			"mtime":  fi.ModTime().Format(time.RFC3339),
			"_mtime": fi.ModTime(),
			"_seq":   seq,
		}
		if data, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
			entry["sha256"] = sha256Hex(data)
		}
		out = append(out, entry)
	}
	// Newest first. Name order alone is wrong within one second
	// (…-9 sorts after …-12), so compare mtime then numeric suffix.
	sort.Slice(out, func(i, j int) bool {
		mi, mj := out[i]["_mtime"].(time.Time), out[j]["_mtime"].(time.Time)
		if !mi.Equal(mj) {
			return mi.After(mj)
		}
		if out[i]["_seq"].(int) != out[j]["_seq"].(int) {
			return out[i]["_seq"].(int) > out[j]["_seq"].(int)
		}
		return out[i]["name"].(string) > out[j]["name"].(string)
	})
	for _, entry := range out {
		delete(entry, "_mtime")
		delete(entry, "_seq")
	}
	return out, nil
}

func (s *Server) toolListConfigBackups(_ context.Context, args map[string]any) (any, error) {
	target := argString(args, "target")
	if target != "" && target != "core" && target != "settings" {
		return nil, fmt.Errorf("target must be core|settings")
	}
	backups, err := s.listBackups(target)
	if err != nil {
		return nil, err
	}
	return map[string]any{"backups": backups, "count": len(backups),
		"dir": s.paths.configBackupDir()}, nil
}

func (s *Server) toolRestoreConfigBackup(ctx context.Context, args map[string]any) (any, error) {
	name := argString(args, "name")
	reload := argBool(args, "reload", false)
	m := backupNameRe.FindStringSubmatch(name)
	if m == nil || name != filepath.Base(name) {
		return nil, fmt.Errorf("备份名不合法: %q (用 list_config_backups 查看可用备份)", name)
	}
	target := m[1]
	data, err := os.ReadFile(filepath.Join(s.paths.configBackupDir(), name))
	if err != nil {
		return nil, fmt.Errorf("read backup %s: %w", name, err)
	}
	if len(data) > configMaxBytes {
		return nil, fmt.Errorf("备份 %s 大小 %d 超过上限 %d, 拒绝恢复", name, len(data), configMaxBytes)
	}
	if target == "settings" && reload {
		if err := requireMihomoBin(parseSettings(string(data)).get("bin_name", "mihomo")); err != nil {
			return nil, fmt.Errorf("%w; reload=true 会重启核心, 未恢复 (可去掉 reload 重试)", err)
		}
	}
	path, bin, err := s.resolveConfigTarget(target)
	if err != nil {
		return nil, err
	}
	result, err := s.writeConfigFile(ctx, target, path, bin, data, reload)
	if result != nil {
		result["restored_from"] = name
	}
	return result, err
}

// --- write pipeline ---

// validateConfigContent checks new content before it replaces the
// target. tmpPath holds the candidate content (same dir/extension as
// the target). Returns status "passed"|"skipped", a warning when
// skipped, and an error (with redacted validator output) on failure.
func (s *Server) validateConfigContent(ctx context.Context, target, bin, tmpPath string, content []byte, secrets []string) (string, string, error) {
	if target == "settings" {
		return s.validateSettingsContent(ctx, tmpPath, content, secrets)
	}
	if strings.HasSuffix(strings.ToLower(tmpPath), ".json") && !json.Valid(content) {
		return "", "", fmt.Errorf("配置不是合法 JSON, 拒绝写入")
	}
	if err := requireMihomoBin(bin); err != nil {
		return "", "", err
	}
	binPath := s.coreBinPath()
	if binPath == "" {
		return "skipped", "未找到内核二进制 mihomo, 跳过内核校验", nil
	}
	configDir := filepath.Dir(tmpPath)
	argv := []string{"-t", "-d", configDir, "-f", tmpPath}
	// Run the validator directly (not runFixed): its output may echo
	// config lines containing restored secrets, and placeholder
	// originals must be scrubbed before generic redaction patterns
	// rewrite e.g. a URL query and break exact-match scrubbing of
	// the path token.
	vctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	out, err := s.runner(vctx, binPath, argv...)
	cancel()
	if err != nil {
		scrubbed := out
		for _, secret := range secrets {
			if secret != "" {
				scrubbed = strings.ReplaceAll(scrubbed, secret, "***")
			}
		}
		scrubbed = redactText(scrubbed, s.token, s.currentControllerSecret())
		return "", "", fmt.Errorf("内核校验未通过 (%s %s), 未写入:\n%s",
			bin, strings.Join(argv, " "), truncateOutput(strings.TrimSpace(scrubbed), 4096))
	}
	return "passed", "", nil
}

func (s *Server) coreBinPath() string {
	if st, err := s.settings(); err == nil {
		if raw := st.Raw["bin_path"]; raw != "" {
			if expanded := expandSettingsValue(raw, st, s.paths.MihomoDir); expanded != "" &&
				!strings.Contains(expanded, "$") {
				if !filepath.IsAbs(expanded) {
					expanded = filepath.Join(s.paths.MihomoDir, expanded)
				}
				if fi, err := os.Stat(expanded); err == nil && !fi.IsDir() {
					return expanded
				}
			}
		}
	}
	candidate := filepath.Join(s.paths.MihomoDir, "bin", "mihomo")
	if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
		return candidate
	}
	return ""
}

// validateSettingsContent checks settings.ini as what it is: a shell
// script sourced by the Mihomo scripts. The shipped file mixes
// key=value assignments with shell segments (busybox PATH probe,
// mkdir, arrays), so a per-line key=value requirement rejects the
// real file. Validation is `sh -n` syntax check on the temp file
// (never executed), plus a NUL check. Non-assignment shell lines are
// accepted; broken shell syntax (unbalanced quotes/if/array) is
// rejected. /system/bin/sh (mksh, array-capable) is preferred on
// device; off-device bash (also array-capable, unlike dash) then
// plain "sh" are fallbacks for tests/CI.
func (s *Server) validateSettingsContent(ctx context.Context, tmpPath string, content []byte, secrets []string) (string, string, error) {
	if strings.ContainsRune(string(content), '\x00') {
		return "", "", fmt.Errorf("settings 内容含 NUL 字节, 拒绝写入")
	}
	shell := ""
	if _, err := os.Stat("/system/bin/sh"); err == nil {
		shell = "/system/bin/sh"
	} else if p, err := exec.LookPath("bash"); err == nil {
		shell = p
	} else if p, err := exec.LookPath("sh"); err == nil {
		shell = p
	}
	if shell == "" {
		return "skipped", "未找到 sh, 跳过 settings 语法校验", nil
	}
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	out, err := s.runner(vctx, shell, "-n", tmpPath)
	cancel()
	if err != nil {
		scrubbed := out
		for _, secret := range secrets {
			if secret != "" {
				scrubbed = strings.ReplaceAll(scrubbed, secret, "***")
			}
		}
		scrubbed = redactText(scrubbed, s.token, s.currentControllerSecret())
		return "", "", fmt.Errorf("settings shell 语法校验未通过 (%s -n), 未写入:\n%s",
			shell, truncateOutput(strings.TrimSpace(scrubbed), 4096))
	}
	return "passed", "", nil
}

// backupCurrentFile copies path into run/config-backups/<target>-<ts>
// (0600, dir 0700) and prunes to the newest configBackupsKeep per
// target. Returns the backup name, or "" if path does not exist.
func (s *Server) backupCurrentFile(target, path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	dir := s.paths.configBackupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o700)
	base := target + "-" + time.Now().Format("20060102-150405")
	name := base
	for i := 1; ; i++ {
		if _, err := os.Stat(filepath.Join(dir, name)); os.IsNotExist(err) {
			break
		}
		name = base + "-" + strconv.Itoa(i)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		return "", err
	}
	// Prune oldest beyond the keep count for this target.
	if backups, err := s.listBackups(target); err == nil && len(backups) > configBackupsKeep {
		for _, old := range backups[configBackupsKeep:] {
			_ = os.Remove(filepath.Join(dir, old["name"].(string)))
		}
	}
	return name, nil
}

type configWriteOptions struct {
	reload      bool
	dryRun      bool
	expectedSHA string
	expectedSet bool
}

func (s *Server) writeConfigFile(ctx context.Context, target, path, bin string, content []byte, reload bool) (map[string]any, error) {
	return s.writeConfigFileOpts(ctx, target, path, bin, content, configWriteOptions{reload: reload})
}

// writeConfigFileOpts is the shared safety pipeline for update/restore:
// expected_sha256 check -> temp file in the target dir -> validate ->
// (dry_run stops here with a redacted diff) -> backup current ->
// atomic rename (mode/owner preserved) -> optional reload with
// process+controller health check and rollback.
func (s *Server) writeConfigFileOpts(ctx context.Context, target, path, bin string, content []byte, opts configWriteOptions) (map[string]any, error) {
	reload := opts.reload
	if len(content) > configMaxBytes {
		return nil, fmt.Errorf("内容 %d 字节超过上限 %d, 拒绝写入", len(content), configMaxBytes)
	}
	dir := filepath.Dir(path)
	oldData, oldErr := os.ReadFile(path)
	oldSHA := ""
	mode := os.FileMode(0o644)
	var uid, gid int
	hasOwner := false
	if oldErr == nil {
		oldSHA = sha256Hex(oldData)
		if fi, err := os.Stat(path); err == nil {
			mode = fi.Mode().Perm()
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				uid, gid, hasOwner = int(st.Uid), int(st.Gid), true
			}
		}
	} else if !os.IsNotExist(oldErr) {
		return nil, fmt.Errorf("read current config %s: %w", path, oldErr)
	}

	// Optimistic concurrency: refuse before validation/backup/write
	// if the file changed since the caller read it. The error carries
	// the current sha256 so the caller can re-read and retry.
	if opts.expectedSet && opts.expectedSHA != oldSHA {
		s.auditConfigWrite(target, path, oldSHA, sha256Hex(content), len(content), "", "skipped", reload, "rejected: expected-sha256-mismatch")
		current := oldSHA
		if current == "" {
			current = "(文件不存在)"
		}
		return nil, fmt.Errorf("expected_sha256 不匹配: 当前文件 sha256=%s, 提交时预期 %s。文件可能已被改动, 未校验未写入未备份; 请重新 get_config_file 后再改", current, opts.expectedSHA)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	// Record pre-write controller health when a reload is planned, so
	// a controller that was already broken before the write does not
	// force a rollback of an otherwise good config (see reload below).
	var preHealth controllerHealth
	if reload && !opts.dryRun {
		preHealth = s.controllerHealthFor(ctx, target, bin)
	}

	tmp, err := os.CreateTemp(dir, ".mcp-config-*"+filepath.Ext(path))
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op after successful rename
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return nil, err
	}
	if hasOwner {
		_ = os.Chown(tmpPath, uid, gid) // best effort; root normally can
	}

	// Secrets that validator output must never echo: every original
	// behind a placeholder in the current file.
	var secrets []string
	if oldErr == nil {
		_, mapping := redactConfig(string(oldData), target)
		for _, orig := range mapping {
			secrets = append(secrets, orig)
		}
	}
	validation, warning, err := s.validateConfigContent(ctx, target, bin, tmpPath, content, secrets)
	if err != nil {
		result := "rejected: validation"
		if opts.dryRun {
			result = "dry-run rejected: validation"
		}
		s.auditConfigWrite(target, path, oldSHA, sha256Hex(content), len(content), "", "failed", reload, result)
		return nil, err
	}

	if opts.dryRun {
		diff, added, removed, truncated := redactedConfigDiff(string(oldData), string(content), target, s.token, s.currentControllerSecret())
		result := map[string]any{
			"ok":             true,
			"dry_run":        true,
			"would_write":    oldSHA != sha256Hex(content),
			"target":         target,
			"path":           path,
			"old_sha256":     oldSHA,
			"new_sha256":     sha256Hex(content),
			"size":           len(content),
			"backup":         "",
			"validation":     validation,
			"diff":           diff,
			"diff_added":     added,
			"diff_removed":   removed,
			"diff_truncated": truncated,
			"reload":         map[string]any{"requested": reload, "performed": false},
			"note":           "dry_run: 已完成占位符恢复与校验并生成脱敏 diff, 未写文件、未备份、未 reload。diff 中敏感值统一为 __MIHOMO_REDACTED__。",
		}
		if warning != "" {
			result["validation_warning"] = warning
		}
		if reload {
			result["reload"].(map[string]any)["note"] = "dry_run 下 reload 不执行"
		}
		s.auditConfigWrite(target, path, oldSHA, sha256Hex(content), len(content), "", validation, reload, "dry-run ok")
		return result, nil
	}

	backupName, err := s.backupCurrentFile(target, path)
	if err != nil {
		return nil, fmt.Errorf("备份当前配置失败, 未写入: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return nil, fmt.Errorf("原子替换 %s 失败: %w", path, err)
	}

	result := map[string]any{
		"ok":         true,
		"target":     target,
		"path":       path,
		"old_sha256": oldSHA,
		"new_sha256": sha256Hex(content),
		"size":       len(content),
		"backup":     backupName,
		"validation": validation,
		"reload":     map[string]any{"requested": reload},
	}
	if warning != "" {
		result["validation_warning"] = warning
	}
	auditResult := "ok"

	if reload {
		reloadInfo := result["reload"].(map[string]any)
		out, restartErr := s.runScript(ctx, 120*time.Second, "mihomo.service", "restart")
		reloadInfo["output"] = out
		health := s.waitCoreHealthy(ctx, target, bin, preHealth)
		coreUp := restartErr == nil && health.ok
		reloadInfo["ok"] = coreUp
		reloadInfo["process_up"] = health.processUp
		reloadInfo["controller_health_before"] = preHealth.state()
		reloadInfo["controller_health_after"] = health.after.state()
		reloadInfo["controller_health_required"] = health.required
		if health.detail != "" {
			reloadInfo["health_detail"] = health.detail
		}
		if target == "settings" {
			reloadInfo["note"] = "settings 已随核心重启生效; mcp_allow_write/mcp_allow_config_write/mcp_allow_cidrs 热重读即时生效, mcp_enable/mcp_listen/token 需另行重启 MCP (/data/adb/modules/mihomo_for_root/mcp/mihomo.mcp restart)"
		}
		if !coreUp {
			reason := health.reason
			if restartErr != nil {
				reason = "核心重启命令失败: " + restartErr.Error()
			}
			result["rollback_reason"] = reason
			reloadInfo["rollback_reason"] = reason
			// Roll back to the pre-write backup and restart again so
			// a bad config never leaves the device without proxy.
			result["ok"] = false
			auditResult = "reload-failed"
			if health.required && health.processUp && !health.after.ok {
				auditResult = "reload-failed: controller-unhealthy"
			} else if !health.processUp {
				auditResult = "reload-failed: core-process-down"
			}
			if backupName != "" {
				if rbErr := s.restoreBackupFile(target, path, backupName); rbErr == nil {
					out2, _ := s.runScript(ctx, 120*time.Second, "mihomo.service", "restart")
					reloadInfo["rollback_output"] = out2
					result["rolled_back"] = true
					result["rolled_back_to"] = backupName
					auditResult += ", rolled back to " + backupName
				} else {
					result["rolled_back"] = false
					result["rollback_error"] = rbErr.Error()
					auditResult = "reload-failed, rollback failed"
				}
			} else {
				result["rolled_back"] = false
				result["rollback_error"] = "写入前无原文件, 无备份可回滚"
			}
			if restartErr != nil {
				reloadInfo["error"] = restartErr.Error()
			}
		}
	}
	s.auditConfigWrite(target, path, oldSHA, sha256Hex(content), len(content), backupName, validation, reload, auditResult)
	return result, nil
}

// restoreBackupFile atomically puts a backup's content back at path
// (used for reload rollback; no validation, it was the live config).
func (s *Server) restoreBackupFile(target, path, backupName string) error {
	data, err := os.ReadFile(filepath.Join(s.paths.configBackupDir(), backupName))
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mcp-config-*"+filepath.Ext(path))
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, mode)
	return os.Rename(tmpPath, path)
}

// coreRunning reports whether the core pid file points at a live
// process. A field so tests can substitute it.
func (s *Server) coreRunning() bool {
	pidData, err := os.ReadFile(filepath.Join(s.paths.runDir(), "mihomo.pid"))
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
	if err != nil || pid <= 0 {
		return false
	}
	_, err = os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

func (s *Server) waitCoreUp(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if s.coreUpCheck() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (s *Server) auditConfigWrite(target, path, oldSHA, newSHA string, size int, backup, validation string, reload bool, result string) {
	s.auditLine(fmt.Sprintf("%s config-write target=%s path=%s old_sha256=%s new_sha256=%s size=%d backup=%s validation=%s reload=%v result=%s",
		time.Now().Format(time.RFC3339), target, path, oldSHA, newSHA, size,
		backup, validation, reload, result))
}

// --- reload health check ---

// controllerHealth is the pre/post-write controller state. applicable
// is false when bin_name is not mihomo (only mihomo is supported; a
// settings write correcting bin_name is judged by process liveness).
type controllerHealth struct {
	applicable bool
	ok         bool
	detail     string
}

func (h controllerHealth) state() string {
	if !h.applicable {
		return "not-applicable"
	}
	if h.ok {
		return "ok"
	}
	return "unhealthy"
}

// probeControllerHealth is the default controllerHealthCheck: GET
// /version through the regular controller client (fresh derivation,
// no environment proxy, WithoutCancel, loopback-first).
func (s *Server) probeControllerHealth(ctx context.Context) (bool, string) {
	_, err := s.controller.doTimeout(ctx, http.MethodGet, "/version", nil, 3*time.Second)
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}

func (s *Server) controllerHealthFor(ctx context.Context, target, bin string) controllerHealth {
	effectiveBin := bin
	if target == "settings" {
		if st, err := s.settings(); err == nil {
			effectiveBin = st.get("bin_name", "mihomo")
		}
	}
	if effectiveBin != "mihomo" {
		return controllerHealth{applicable: false, detail: unsupportedCoreError(effectiveBin).Error() + "; 仅检查进程存活"}
	}
	ok, detail := s.controllerHealthCheck(ctx)
	return controllerHealth{applicable: true, ok: ok, detail: detail}
}

type coreHealthResult struct {
	ok        bool
	processUp bool
	after     controllerHealth
	required  bool
	reason    string
	detail    string
}

// waitCoreHealthy polls process liveness (and controller /version
// when required) within coreUpTimeout. Controller health is only
// required when it was healthy before the write: if it was already
// broken, the write is judged by process liveness alone and the
// post state is reported, so a pre-existing controller problem does
// not force rolling back a good config.
func (s *Server) waitCoreHealthy(ctx context.Context, target, bin string, pre controllerHealth) coreHealthResult {
	res := coreHealthResult{required: pre.applicable && pre.ok}
	deadline := time.Now().Add(coreUpTimeout)
	for {
		res.processUp = s.coreUpCheck()
		if res.processUp && res.required {
			res.after = s.controllerHealthFor(ctx, target, bin)
			if res.after.ok {
				res.ok = true
				return res
			}
		} else if res.processUp && !res.required {
			// One bounded probe for reporting; not a gate.
			res.after = s.controllerHealthFor(ctx, target, bin)
			res.ok = true
			if res.after.applicable && !res.after.ok {
				res.detail = "controller 写入前已不健康, 本次仅以进程存活判定, 未因 controller 回滚: " + res.after.detail
			} else if !res.after.applicable {
				res.detail = res.after.detail
			}
			return res
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !res.processUp {
		res.reason = "核心进程在超时内未起来"
		res.after = controllerHealth{applicable: pre.applicable, detail: "进程未起来, 未探 controller"}
	} else {
		res.reason = "核心进程已起来但 controller /version 无正常响应: " + res.after.detail
	}
	return res
}

// --- redacted diff for dry_run ---

// redactedConfigDiff diffs old vs new after redacting both sides and
// normalizing placeholder numbering (__MIHOMO_REDACTED_n__ ->
// __MIHOMO_REDACTED__) so renumbering alone produces no noise. Every
// original secret value from either side, plus the MCP token and
// controller secret, is scrubbed from the output as a second line of
// defense. A changed secret therefore shows as an unchanged
// __MIHOMO_REDACTED__ line; that is deliberate (no secret-derived
// fingerprint is emitted). Output is capped at 200 diff lines /
// 16KiB with a truncated flag; counts are always exact.
func redactedConfigDiff(oldText, newText, target string, extraSecrets ...string) (diff string, added, removed int, truncated bool) {
	oldRedacted, oldMapping := redactConfig(oldText, target)
	newRedacted, newMapping := redactConfig(newText, target)
	normalize := func(text string) string {
		return placeholderRe.ReplaceAllString(text, "__MIHOMO_REDACTED__")
	}
	oldLines := splitDiffLines(normalize(oldRedacted))
	newLines := splitDiffLines(normalize(newRedacted))

	secrets := append([]string{}, extraSecrets...)
	for _, v := range oldMapping {
		secrets = append(secrets, v)
	}
	for _, v := range newMapping {
		secrets = append(secrets, v)
	}

	ops := diffLines(oldLines, newLines)
	var b strings.Builder
	shown := 0
	for _, op := range ops {
		switch op.kind {
		case '+':
			added++
		case '-':
			removed++
		default:
			continue
		}
		if shown >= 200 || b.Len() >= 16*1024 {
			truncated = true
			continue
		}
		line := string(op.kind) + " " + op.text + "\n"
		for _, secret := range secrets {
			if secret != "" {
				line = strings.ReplaceAll(line, secret, "__MIHOMO_REDACTED__")
			}
		}
		line = redactText(line)
		b.WriteString(line)
		shown++
	}
	if added == 0 && removed == 0 {
		return "(脱敏后无差异; 若只改了 secret/订阅等敏感值, diff 不显示其内容)", 0, 0, false
	}
	return strings.TrimRight(b.String(), "\n"), added, removed, truncated
}

func splitDiffLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

type diffOp struct {
	kind byte // ' ', '+', '-'
	text string
}

// diffLines is an LCS line diff with common prefix/suffix trimming.
// Very large inputs fall back to prefix/suffix only (middle shown as
// remove-all + add-all) to avoid quadratic blowup on huge configs.
func diffLines(oldLines, newLines []string) []diffOp {
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(oldLines)-prefix && suffix < len(newLines)-prefix &&
		oldLines[len(oldLines)-1-suffix] == newLines[len(newLines)-1-suffix] {
		suffix++
	}
	oldMid := oldLines[prefix : len(oldLines)-suffix]
	newMid := newLines[prefix : len(newLines)-suffix]

	var ops []diffOp
	if len(oldMid)*len(newMid) > 4_000_000 {
		for _, line := range oldMid {
			ops = append(ops, diffOp{'-', line})
		}
		for _, line := range newMid {
			ops = append(ops, diffOp{'+', line})
		}
		return ops
	}
	// LCS lengths table.
	lcs := make([][]int, len(oldMid)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(newMid)+1)
	}
	for i := len(oldMid) - 1; i >= 0; i-- {
		for j := len(newMid) - 1; j >= 0; j-- {
			if oldMid[i] == newMid[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	i, j := 0, 0
	for i < len(oldMid) && j < len(newMid) {
		switch {
		case oldMid[i] == newMid[j]:
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			ops = append(ops, diffOp{'-', oldMid[i]})
			i++
		default:
			ops = append(ops, diffOp{'+', newMid[j]})
			j++
		}
	}
	for ; i < len(oldMid); i++ {
		ops = append(ops, diffOp{'-', oldMid[i]})
	}
	for ; j < len(newMid); j++ {
		ops = append(ops, diffOp{'+', newMid[j]})
	}
	return ops
}
