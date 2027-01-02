package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Paths holds filesystem locations. Defaults are the real Android paths;
// environment overrides exist for local tests with mock directories.
type Paths struct {
	MihomoDir        string
	ModuleDir     string
	ScriptsDir    string
	ControllerURL string
}

func loadPaths() Paths {
	p := Paths{
		MihomoDir:        envOr("MIHOMO_MCP_MIHOMO_DIR", "/data/adb/mihomo"),
		ModuleDir:     envOr("MIHOMO_MCP_MODULE_DIR", "/data/adb/modules/mihomo_for_root"),
		ControllerURL: os.Getenv("MIHOMO_MCP_CONTROLLER_URL"), // empty = derive from core config
	}
	p.ScriptsDir = envOr("MIHOMO_MCP_SCRIPTS_DIR", filepath.Join(p.MihomoDir, "scripts"))
	return p
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func (p Paths) settingsPath() string { return filepath.Join(p.MihomoDir, "settings.ini") }
func (p Paths) tokenPath() string    { return filepath.Join(p.MihomoDir, "mcp.token") }
func (p Paths) secretPath() string   { return filepath.Join(p.MihomoDir, "mcp.controller-secret") }
func (p Paths) runDir() string       { return filepath.Join(p.MihomoDir, "run") }
func (p Paths) auditPath() string    { return filepath.Join(p.runDir(), "mcp-audit.log") }
func (p Paths) modulePropPath() string {
	return filepath.Join(p.ModuleDir, "module.prop")
}
func (p Paths) tailscaleBinPath() string {
	return filepath.Join(p.ModuleDir, "tailscale", "tailscale")
}
func (p Paths) tailscaleScriptPath() string {
	return filepath.Join(p.ModuleDir, "tailscale", "mihomo.tailscale")
}
func (p Paths) tailscaleSocketPath() string {
	return filepath.Join(p.runDir(), "tailscaled.sock")
}

// Settings is a parsed (never sourced/executed) view of settings.ini.
type Settings struct {
	Raw        map[string]string
	ArrayCount map[string]int
}

var (
	assignRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	quotedRe = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
)

func parseSettingsFile(path string) (*Settings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseSettings(string(data)), nil
}

func parseSettings(content string) *Settings {
	s := &Settings{Raw: map[string]string{}, ArrayCount: map[string]int{}}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := assignRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, val := m[1], strings.TrimSpace(m[2])
		if strings.HasPrefix(val, "(") {
			// Array value: record element count only; contents may hold
			// subscription URLs and are never exposed verbatim.
			inner := strings.TrimSuffix(strings.TrimPrefix(val, "("), ")")
			count := 0
			for _, q := range quotedRe.FindAllStringSubmatch(inner, -1) {
				v := q[1]
				if v == "" {
					v = q[2]
				}
				if strings.TrimSpace(v) != "" {
					count++
				}
			}
			if count == 0 && strings.TrimSpace(inner) != "" {
				count = len(strings.Fields(inner))
			}
			s.ArrayCount[key] = count
			s.Raw[key] = fmt.Sprintf("(%d items)", count)
			continue
		}
		s.Raw[key] = unquote(val)
	}
	return s
}

func unquote(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func (s *Settings) get(key, def string) string {
	if v, ok := s.Raw[key]; ok && v != "" {
		return v
	}
	return def
}

// unsupportedCoreError is the single mcp28 gate for a non-mihomo
// bin_name: other cores were removed, so core/controller/config tools
// refuse explicitly instead of silently treating the core (or its
// config file) as mihomo. settings.ini itself stays readable/writable
// so bin_name can be corrected back to mihomo over MCP.
func unsupportedCoreError(bin string) error {
	return fmt.Errorf("当前内核 %s 不支持: 其他内核已移除, 只支持 mihomo; 请将 settings.ini 的 bin_name 改为 mihomo 后重试", bin)
}

func requireMihomoBin(bin string) error {
	if bin != "mihomo" {
		return unsupportedCoreError(bin)
	}
	return nil
}

func (s *Settings) getBool(key string, def bool) bool {
	v, ok := s.Raw[key]
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return b
}

// MCPConfig is the effective MCP configuration derived from settings.ini.
type MCPConfig struct {
	Enable     bool
	Listen     string
	AllowCIDRs []*net.IPNet
	AllowWrite bool
	// AllowConfigWrite is the resolved config-level write permission
	// (update_config_file / restore_config_backup / raw config read).
	// It is only ever true when AllowWrite is also true.
	AllowConfigWrite bool
	// ConfigWriteSetting is the normalized mcp_allow_config_write
	// value: "inherit" (default), "true" or "false". Invalid values
	// normalize to "inherit" and set ConfigWriteWarning.
	ConfigWriteSetting string
	ConfigWriteWarning string
	// ReloadWarning is set when a hot reload of settings.ini
	// (mcp22) could not apply some value and kept the previous
	// one; empty when the last reload applied cleanly.
	ReloadWarning      string
	LockdownController bool
}

// resolveConfigWrite parses the tri-state mcp_allow_config_write
// setting. Backward compatibility is the point: absent/empty/inherit
// follows mcp_allow_write exactly as in mcp6, so an upgrade never
// silently downgrades a device that already had write access.
// "false" keeps operational write tools but refuses whole-config
// writes and raw (unredacted) config reads. "true" only takes
// effect together with mcp_allow_write=true; the master switch
// always wins. Invalid values behave as inherit and warn.
func resolveConfigWrite(s *Settings, allowWrite bool) (resolved bool, setting, warning string) {
	raw := strings.ToLower(strings.TrimSpace(s.Raw["mcp_allow_config_write"]))
	switch raw {
	case "", "inherit":
		return allowWrite, "inherit", ""
	case "true":
		if !allowWrite {
			return false, "true", "mcp_allow_config_write=true 但 mcp_allow_write=false: 总开关优先, 配置写仍关闭"
		}
		return true, "true", ""
	case "false":
		return false, "false", ""
	default:
		return allowWrite, "inherit", fmt.Sprintf("mcp_allow_config_write=%q 不是 inherit/true/false, 已按 inherit 处理", raw)
	}
}

const defaultAllowCIDRs = "100.64.0.0/10 fd7a:115c:a1e0::/48 127.0.0.0/8 ::1/128"

func parseAllowCIDRs(cidrStr string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Fields(cidrStr) {
		_, network, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid mcp_allow_cidrs entry %q: %w", part, err)
		}
		out = append(out, network)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("mcp_allow_cidrs is empty; refusing (fail closed)")
	}
	return out, nil
}

func cidrsEqual(a, b []*net.IPNet) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].String() != b[i].String() {
			return false
		}
	}
	return true
}

// applyHotSettings re-applies the settings that are safe to change
// while mihomo-mcp keeps running (mcp22): mcp_allow_write,
// mcp_allow_config_write and mcp_allow_cidrs. It is called before
// every request so hand-editing settings.ini (or update_config_file
// target=settings) takes effect without restarting MCP -- before
// this, permissions were read once at startup and a manual
// mcp_allow_config_write=false silently did nothing until restart.
// A value that fails to parse keeps the previous effective value
// and is reported in ReloadWarning instead of silently flipping
// permissions. mcp_enable / mcp_listen / mcp_lockdown_controller
// and the bearer token are NOT hot-reloaded: they need an MCP
// restart (mihomo.mcp restart), as documented in docs/mcp.md.
// Returns whether any effective value changed.
func (cfg *MCPConfig) applyHotSettings(s *Settings) bool {
	var warnings []string
	changed := false

	allowWrite := cfg.AllowWrite
	if raw, ok := s.Raw["mcp_allow_write"]; ok && strings.TrimSpace(raw) != "" {
		if b, err := strconv.ParseBool(strings.TrimSpace(raw)); err != nil {
			warnings = append(warnings, fmt.Sprintf(
				"mcp_allow_write=%q 不是 true/false, 保留旧值 %v", raw, cfg.AllowWrite))
		} else {
			allowWrite = b
		}
	} else if !ok {
		allowWrite = false // absent = default, same as startup
	} else {
		allowWrite = false // empty = false, same as startup getBool
	}
	resolved, setting, warning := resolveConfigWrite(s, allowWrite)
	if warning != "" {
		warnings = append(warnings, warning)
	}
	if allowWrite != cfg.AllowWrite || resolved != cfg.AllowConfigWrite ||
		setting != cfg.ConfigWriteSetting || warning != cfg.ConfigWriteWarning {
		changed = true
	}
	cfg.AllowWrite = allowWrite
	cfg.AllowConfigWrite = resolved
	cfg.ConfigWriteSetting = setting
	cfg.ConfigWriteWarning = warning

	if cidrs, err := parseAllowCIDRs(s.get("mcp_allow_cidrs", defaultAllowCIDRs)); err != nil {
		warnings = append(warnings, err.Error()+", 保留旧 mcp_allow_cidrs")
	} else if !cidrsEqual(cidrs, cfg.AllowCIDRs) {
		cfg.AllowCIDRs = cidrs
		changed = true
	}

	reloadWarning := strings.Join(warnings, "; ")
	if reloadWarning != cfg.ReloadWarning {
		cfg.ReloadWarning = reloadWarning
		changed = true
	}
	return changed
}

func mcpConfigFromSettings(s *Settings) (*MCPConfig, error) {
	cfg := &MCPConfig{
		Enable:             s.getBool("mcp_enable", false),
		Listen:             s.get("mcp_listen", "0.0.0.0:9979"),
		AllowWrite:         s.getBool("mcp_allow_write", false),
		LockdownController: s.getBool("mcp_lockdown_controller", true),
	}
	cfg.AllowConfigWrite, cfg.ConfigWriteSetting, cfg.ConfigWriteWarning =
		resolveConfigWrite(s, cfg.AllowWrite)
	cidrs, err := parseAllowCIDRs(s.get("mcp_allow_cidrs", defaultAllowCIDRs))
	if err != nil {
		return nil, err
	}
	cfg.AllowCIDRs = cidrs
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return nil, fmt.Errorf("invalid mcp_listen %q: %w", cfg.Listen, err)
	}
	return cfg, nil
}

// ensureSecretFile returns the contents of path, generating a fresh
// 32-byte base64url secret with 0600 permissions if the file is absent
// or empty.
func ensureSecretFile(path string) (string, error) {
	if data, err := os.ReadFile(path); err == nil {
		if v := strings.TrimSpace(string(data)); v != "" {
			// Tighten permissions on pre-existing files.
			_ = os.Chmod(path, 0o600)
			return v, nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(buf)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		return "", err
	}
	return secret, nil
}

func readSecretFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
