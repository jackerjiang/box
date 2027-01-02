package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeMihomoDir creates a temp mihomo dir with settings.ini and a mihomo
// config, returning Paths for deriveController.
func writeMihomoDir(t *testing.T, settings, configName, config string) Paths {
	t.Helper()
	mihomoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(mihomoDir, "mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mihomoDir, "settings.ini"),
		[]byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	if configName != "" {
		if err := os.WriteFile(filepath.Join(mihomoDir, "mihomo", configName),
			[]byte(config), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Paths{MihomoDir: mihomoDir, ModuleDir: t.TempDir()}
}

const mihomoSettings = `
bin_name="mihomo"
name_mihomo_config="config.yaml"
mihomo_config="${mihomo_dir}/mihomo/${name_mihomo_config}"
mcp_enable="true"
mcp_lockdown_controller="true"
`

func TestDeriveControllerCustomPortSecret(t *testing.T) {
	for _, tc := range []struct {
		name       string
		config     string
		wantURL    string
		wantSecret string
	}{
		{"custom unquoted",
			"external-controller: 127.0.0.1:19090\nsecret: abc123\n",
			"http://127.0.0.1:19090", "abc123"},
		{"custom double quoted",
			"external-controller: \"0.0.0.0:19090\"\nsecret: \"abc123\"\n",
			"http://127.0.0.1:19090", "abc123"},
		{"custom single quoted",
			"external-controller: '0.0.0.0:19090'\nsecret: 'abc123'\n",
			"http://127.0.0.1:19090", "abc123"},
		{"empty host clash form",
			"external-controller: :19090\nsecret: abc123\n",
			"http://127.0.0.1:19090", "abc123"},
		{"ipv6 wildcard",
			"external-controller: '[::]:19090'\nsecret: abc123\n",
			"http://127.0.0.1:19090", "abc123"},
		{"lan ip kept",
			"external-controller: 192.168.1.5:19090\nsecret: abc123\n",
			"http://192.168.1.5:19090", "abc123"},
		{"trailing comments",
			"external-controller: 127.0.0.1:19090 # panel\nsecret: abc123 # mine\n",
			"http://127.0.0.1:19090", "abc123"},
		{"secret with spaces and hash quoted",
			"external-controller: 127.0.0.1:19090\nsecret: \"my secret #1\"\n",
			"http://127.0.0.1:19090", "my secret #1"},
		{"nested secret ignored",
			"external-controller: 127.0.0.1:19090\nproxies:\n  - name: x\n    secret: nested\nsecret: real\n",
			"http://127.0.0.1:19090", "real"},
		{"duplicate secret empty first",
			"secret: \"\"\nexternal-controller: 127.0.0.1:19090\nsecret: real\n",
			"http://127.0.0.1:19090", "real"},
		{"duplicate secret empty last",
			"external-controller: 127.0.0.1:19090\nsecret: real\nsecret: \"\"\n",
			"http://127.0.0.1:19090", "real"},
		{"tls only",
			"external-controller-tls: 127.0.0.1:19443\nsecret: abc123\n",
			"https://127.0.0.1:19443", "abc123"},
		{"plain preferred over tls",
			"external-controller: 127.0.0.1:19090\nexternal-controller-tls: 127.0.0.1:19443\nsecret: abc123\n",
			"http://127.0.0.1:19090", "abc123"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := writeMihomoDir(t, mihomoSettings, "config.yaml", tc.config)
			target := deriveController(paths)
			if target.baseURL != tc.wantURL || target.secret != tc.wantSecret {
				t.Fatalf("got %s secret=%q, want %s secret=%q (source %s)",
					target.baseURL, target.secret, tc.wantURL, tc.wantSecret, target.source)
			}
			if !strings.HasPrefix(target.source, "config:") {
				t.Fatalf("source = %q, want config path", target.source)
			}
		})
	}
}

func TestDeriveControllerEmptySecretKeepsLockdownFallback(t *testing.T) {
	paths := writeMihomoDir(t, mihomoSettings, "config.yaml",
		"external-controller: 127.0.0.1:19090\nsecret: \"\"\n")
	if err := os.WriteFile(paths.secretPath(), []byte("lockdown-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := deriveController(paths)
	if target.secret != "lockdown-secret" {
		t.Fatalf("secret = %q, want lockdown fallback", target.secret)
	}
}

func TestDeriveControllerRenamedConfigFile(t *testing.T) {
	// name_mihomo_config renamed: only custom.yml exists. The old code
	// hardcoded mihomo/config.yaml and fell back to 127.0.0.1:9090.
	settings := `
bin_name="mihomo"
name_mihomo_config="custom.yml"
mihomo_config="${mihomo_dir}/mihomo/${name_mihomo_config}"
`
	paths := writeMihomoDir(t, settings, "custom.yml",
		"external-controller: 127.0.0.1:19090\nsecret: abc123\n")
	target := deriveController(paths)
	if target.baseURL != "http://127.0.0.1:19090" || target.secret != "abc123" {
		t.Fatalf("renamed config: got %s secret=%q source=%s",
			target.baseURL, target.secret, target.source)
	}

	// Settings still say config.yaml but only config.yml is on disk.
	paths = writeMihomoDir(t, mihomoSettings, "config.yml",
		"external-controller: 127.0.0.1:19091\nsecret: xyz\n")
	target = deriveController(paths)
	if target.baseURL != "http://127.0.0.1:19091" {
		t.Fatalf("config.yml fallback: got %s source=%s", target.baseURL, target.source)
	}
}

// mcp28: a non-mihomo bin_name must not be silently treated as
// mihomo — the mihomo config on disk is not parsed for a controller,
// and the derivation is marked unsupported (only mihomo).
func TestDeriveControllerUnsupportedCore(t *testing.T) {
	settings := `
bin_name="other-core"
name_mihomo_config="config.yaml"
mihomo_config="${mihomo_dir}/mihomo/${name_mihomo_config}"
`
	paths := writeMihomoDir(t, settings, "config.yaml",
		"external-controller: 127.0.0.1:19090\nsecret: abc123\n")
	target := deriveController(paths)
	if target.baseURL == "http://127.0.0.1:19090" || target.secret == "abc123" {
		t.Fatalf("unsupported core parsed as mihomo: %s secret=%q", target.baseURL, target.secret)
	}
	if !strings.Contains(target.source, "只支持 mihomo") ||
		!strings.Contains(target.source, "other-core") {
		t.Fatalf("source should name unsupported core: %q", target.source)
	}
}

// The device bug: MCP starts before the core/config is final, then the
// config gains a custom controller. Derivation must not be cached.
func TestControllerRederivedPerRequest(t *testing.T) {
	var gotAuth string
	controller := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			if gotAuth != "Bearer abc123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"version":"v1.19.0"}`)
		}))
	defer controller.Close()
	addr := strings.TrimPrefix(controller.URL, "http://")

	// Start with a stale/wrong controller in config (closed port).
	paths := writeMihomoDir(t, mihomoSettings, "config.yaml",
		"external-controller: 127.0.0.1:1\nsecret: wrong\n")
	cfg, err := mcpConfigFromSettings(parseSettings(mihomoSettings))
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(paths, cfg, "test-token")
	out, err := srv.toolGetOverview(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	overview := out.(map[string]any)
	if overview["controller_ok"] != false ||
		overview["controller_addr"] != "127.0.0.1:1" ||
		!strings.Contains(fmt.Sprint(overview["controller_error"]), "connection-refused") {
		t.Fatalf("stale overview wrong: %v", overview)
	}
	if strings.Contains(fmt.Sprint(overview), "wrong") &&
		strings.Contains(fmt.Sprint(overview["controller_error"]), "wrong") {
		t.Fatalf("secret leaked in overview: %v", overview)
	}

	// Config fixed to the real custom controller; no MCP restart.
	config := fmt.Sprintf("external-controller: %s\nsecret: abc123\n", addr)
	if err := os.WriteFile(filepath.Join(paths.MihomoDir, "mihomo", "config.yaml"),
		[]byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = srv.toolGetOverview(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	overview = out.(map[string]any)
	if overview["controller_ok"] != true || overview["controller_addr"] != addr ||
		overview["controller_secret_set"] != true {
		t.Fatalf("fixed overview wrong: %v", overview)
	}
	if gotAuth != "Bearer abc123" {
		t.Fatalf("auth header = %q", gotAuth)
	}
}

func TestControllerIgnoresProxyEnv(t *testing.T) {
	controller := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"version":"v1"}`)
		}))
	defer controller.Close()
	// Dead proxy in env (as when mihomo-mcp is restarted from a shell
	// where the user exported https_proxy for tailscaled).
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	client := newControllerClient(func() controllerTarget {
		return controllerTarget{baseURL: controller.URL, source: "test"}
	})
	if _, err := client.get(context.Background(), "/version"); err != nil {
		t.Fatalf("controller request went through proxy env: %v", err)
	}
}

func TestControllerErrorClasses(t *testing.T) {
	// 401: secret mismatch is named, secret itself never appears.
	controller := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"message":"unauthorized"}`)
		}))
	defer controller.Close()
	client := newControllerClient(func() controllerTarget {
		return controllerTarget{baseURL: controller.URL, secret: "topsecretvalue", source: "config:/x/config.yaml"}
	})
	_, err := client.get(context.Background(), "/version")
	if err == nil || !strings.Contains(err.Error(), "401") ||
		!strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("401 error wrong: %v", err)
	}
	if strings.Contains(err.Error(), "topsecretvalue") {
		t.Fatalf("secret leaked in error: %v", err)
	}
	addr := strings.TrimPrefix(controller.URL, "http://")
	if !strings.Contains(err.Error(), addr) {
		t.Fatalf("error missing controller addr %s: %v", addr, err)
	}
}
