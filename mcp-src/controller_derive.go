package main

import (
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// controllerTarget is the resolved controller endpoint for one request.
// It is re-derived on every controller call (see controllerClient.do),
// never cached at server start: box-mcp starts before the core in
// start.sh, prepare_mihomo may rewrite/append controller settings after
// that, and the user may change the controller port/secret or the core
// config file name at any time. Caching the derivation at startup was a
// real-device bug: a custom controller port+secret config reported
// controller_ok=false while the dashboard panel connected fine.
type controllerTarget struct {
	baseURL    string // e.g. http://127.0.0.1:19090
	secret     string
	source     string // where baseURL came from (no secret material)
	configPath string // core config file consulted, if any
}

// displayAddr returns host:port only — safe for tool output and errors
// (never includes scheme credentials or the secret).
func (t controllerTarget) displayAddr() string {
	u, err := url.Parse(t.baseURL)
	if err != nil || u.Host == "" {
		return t.baseURL
	}
	return u.Host
}

var (
	singControllerRe = regexp.MustCompile(`"external_controller"\s*:\s*"([^"]*)"`)
	singSecretRe     = regexp.MustCompile(`"secret"\s*:\s*"([^"]*)"`)
)

// deriveController resolves the controller base URL and secret.
// An explicit BOX_MCP_CONTROLLER_URL override wins; otherwise the core
// config is parsed so a user-customized controller address or secret
// still works. The config file path comes from settings.ini
// (mihomo_config/name_mihomo_config, sing_config/name_sing_config),
// not a hardcoded name. The secret file written by the lockdown logic
// is the fallback when the config has no (non-empty) secret.
func deriveController(paths Paths) controllerTarget {
	secret := readSecretFile(paths.secretPath())
	if paths.ControllerURL != "" {
		return controllerTarget{
			baseURL: strings.TrimSuffix(paths.ControllerURL, "/"),
			secret:  secret,
			source:  "env:BOX_MCP_CONTROLLER_URL",
		}
	}
	bin := "mihomo"
	var st *Settings
	if parsed, err := parseSettingsFile(paths.settingsPath()); err == nil {
		st = parsed
		bin = st.get("bin_name", "mihomo")
	}
	configPath := resolveCoreConfigPath(paths, st, bin)
	addr, scheme := "", "http"
	if data, err := os.ReadFile(configPath); err == nil {
		var cfgSecret string
		if bin == "sing-box" {
			addr, cfgSecret = parseSingController(data)
		} else {
			var tlsAddr string
			addr, tlsAddr, cfgSecret = parseMihomoController(data)
			if addr == "" && tlsAddr != "" {
				// TLS-only controller: talk https (self-signed certs
				// are the norm here; see transport in controller.go).
				addr, scheme = tlsAddr, "https"
			}
		}
		if cfgSecret != "" {
			secret = cfgSecret
		}
	}
	if addr == "" {
		return controllerTarget{
			baseURL:    "http://127.0.0.1:9090",
			secret:     secret,
			source:     "default:127.0.0.1:9090（未在核心配置中找到 external-controller）",
			configPath: configPath,
		}
	}
	return controllerTarget{
		baseURL:    normalizeControllerAddr(addr, scheme),
		secret:     secret,
		source:     "config:" + configPath,
		configPath: configPath,
	}
}

// resolveCoreConfigPath mirrors box.service: the running core uses
// ${mihomo_config} / ${sing_config} from settings.ini, which are built
// from ${box_dir} and ${name_*_config}. Expand those variables instead
// of assuming mihomo/config.yaml — a renamed config (config.yml, a
// subscription-specific name, ...) previously made MCP silently fall
// back to 127.0.0.1:9090 and report controller_ok=false.
func resolveCoreConfigPath(paths Paths, st *Settings, bin string) string {
	dir, pathKey, nameKey, defName := "mihomo", "mihomo_config", "name_mihomo_config", "config.yaml"
	switch bin {
	case "sing-box":
		dir, pathKey, nameKey, defName = "sing-box", "sing_config", "name_sing_config", "config.json"
	case "xray":
		dir, pathKey, nameKey, defName = "xray", "xray_config", "name_xray_config", "config.json"
	case "v2fly":
		dir, pathKey, nameKey, defName = "v2fly", "v2fly_config", "name_v2fly_config", "config.json"
	case "hysteria":
		dir, pathKey, nameKey, defName = "hysteria", "hysteria_config", "name_hysteria_config", "config.yaml"
	}
	if st != nil {
		if raw := st.Raw[pathKey]; raw != "" {
			if expanded := expandSettingsValue(raw, st, paths.BoxDir); expanded != "" &&
				!strings.Contains(expanded, "$") {
				if !filepath.IsAbs(expanded) {
					expanded = filepath.Join(paths.BoxDir, expanded)
				}
				if fileExists(expanded) {
					return expanded
				}
				// Configured path missing: fall through to the name
				// key / conventional names rather than giving up.
			}
		}
		if name := st.Raw[nameKey]; name != "" && !strings.Contains(name, "$") {
			candidate := filepath.Join(paths.BoxDir, dir, name)
			if fileExists(candidate) {
				return candidate
			}
		}
	}
	// Conventional names, .yml included.
	for _, name := range []string{defName, "config.yml", "config.yaml", "config.json"} {
		candidate := filepath.Join(paths.BoxDir, dir, name)
		if fileExists(candidate) {
			return candidate
		}
	}
	return filepath.Join(paths.BoxDir, dir, defName)
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

var settingsVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// expandSettingsValue expands $var/${var} using settings.ini values,
// with box_dir bound to the actual box directory. Unknown variables
// are left in place so the caller can reject the result.
func expandSettingsValue(value string, st *Settings, boxDir string) string {
	for i := 0; i < 4; i++ { // bounded: values may nest one level
		expanded := settingsVarRe.ReplaceAllStringFunc(value, func(m string) string {
			sub := settingsVarRe.FindStringSubmatch(m)
			name := sub[1]
			if name == "" {
				name = sub[2]
			}
			if name == "box_dir" {
				return boxDir
			}
			if v, ok := st.Raw[name]; ok && !strings.HasPrefix(v, "(") {
				return v
			}
			return m
		})
		if expanded == value {
			break
		}
		value = expanded
	}
	return value
}

// parseMihomoController extracts top-level external-controller,
// external-controller-tls and secret from mihomo YAML. Only column-0
// keys count (nested "secret:" under proxies etc. must not match).
// Duplicate keys: the last non-empty value wins, matching the lockdown
// logic which appends at end of file; an empty secret (secret: "")
// never overrides a real one or the lockdown secret file.
func parseMihomoController(data []byte) (addr, tlsAddr, secret string) {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, rest, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") ||
			strings.HasPrefix(line, "#") {
			continue
		}
		value := parseYAMLScalar(rest)
		if value == "" {
			continue
		}
		switch key {
		case "external-controller":
			addr = value
		case "external-controller-tls":
			tlsAddr = value
		case "secret":
			secret = value
		}
	}
	return addr, tlsAddr, secret
}

// parseYAMLScalar parses the value part of a "key: value" YAML line:
// double/single quoted (spaces and '#' inside quotes are kept),
// unquoted with an optional trailing " # comment".
func parseYAMLScalar(rest string) string {
	v := strings.TrimSpace(rest)
	if v == "" || v == "~" || v == "null" {
		return ""
	}
	switch v[0] {
	case '"':
		// Find the closing quote, honoring backslash escapes.
		for i := 1; i < len(v); i++ {
			if v[i] == '\\' {
				i++
				continue
			}
			if v[i] == '"' {
				if unq, err := strconv.Unquote(v[:i+1]); err == nil {
					return unq
				}
				return v[1:i]
			}
		}
		return strings.Trim(v, `"`)
	case '\'':
		// YAML single quotes escape themselves by doubling.
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			if v[i] == '\'' {
				if i+1 < len(v) && v[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String()
			}
			b.WriteByte(v[i])
		}
		return b.String()
	default:
		if idx := strings.Index(v, " #"); idx >= 0 {
			v = strings.TrimSpace(v[:idx])
		}
		return v
	}
}

// parseSingController extracts experimental.clash_api values from
// sing-box JSON, falling back to regex if the file is not strict JSON.
func parseSingController(data []byte) (addr, secret string) {
	var cfg struct {
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
				Secret             string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(data, &cfg); err == nil &&
		(cfg.Experimental.ClashAPI.ExternalController != "" ||
			cfg.Experimental.ClashAPI.Secret != "") {
		return cfg.Experimental.ClashAPI.ExternalController,
			cfg.Experimental.ClashAPI.Secret
	}
	if m := singControllerRe.FindSubmatch(data); m != nil {
		addr = string(m[1])
	}
	if m := singSecretRe.FindSubmatch(data); m != nil {
		secret = string(m[1])
	}
	return addr, secret
}

// normalizeControllerAddr turns a config listen address into a dialable
// base URL. Wildcard and empty hosts are reached via loopback:
// "0.0.0.0:19090", "[::]:19090" and the common clash form ":19090"
// (empty host) all become http://127.0.0.1:19090. Dialing the raw
// forms does not reliably reach a loopback-bound controller.
func normalizeControllerAddr(addr, scheme string) string {
	addr = strings.TrimSpace(addr)
	if strings.Contains(addr, "://") {
		return strings.TrimSuffix(addr, "/")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Bare port ("19090") or unbracketed IPv6 forms.
		if _, convErr := strconv.Atoi(addr); convErr == nil {
			host, port = "", addr
		} else if strings.HasPrefix(addr, ":::") {
			host, port = "", strings.TrimPrefix(addr, ":::")
		} else {
			return scheme + "://" + addr
		}
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}
