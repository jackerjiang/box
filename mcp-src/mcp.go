package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// mcpVersion 与 buildCommit 由构建时 -ldflags -X 注入（见 build.sh 与
// .github/workflows）：mcpVersion 取 module.prop 的 version，保证
// /healthz、MCP serverInfo、get_overview 报的版本与模块包一致。
// 本地直接 go build 未注入时为 "dev"，不冒充正式版本。
var (
	mcpVersion  = "dev"
	buildCommit = "dev"
)

var supportedProtocolVersions = []string{"2025-06-18", "2025-03-26"}

// Server is the MCP server state.
type Server struct {
	paths       Paths
	cfg         *MCPConfig
	token       string
	controller  *controllerClient
	runner      commandRunner
	coreUpCheck func() bool
	// procRoot is /proc on device; tests point it at a fake tree.
	procRoot string
	// controllerHealthCheck probes controller /version; a field so
	// tests can substitute it. Returns (healthy, detail).
	controllerHealthCheck func(ctx context.Context) (bool, string)
	// cfgMu guards cfg fields that hot-reload from settings.ini
	// before every request (mcp22); readers take cfgSnapshot().
	cfgMu       sync.Mutex
	writeMu     sync.Mutex
	auditMu     sync.Mutex
	authLimiter *authLimiter
	// ruleSetCache holds parsed rule-provider entries keyed by file
	// path, validated by mtime+size (see ruleset.go).
	ruleSetMu    sync.Mutex
	ruleSetCache map[string]cachedRuleSet
	startedAt    time.Time
}

func newServer(paths Paths, cfg *MCPConfig, token string) *Server {
	s := &Server{
		paths:       paths,
		cfg:         cfg,
		token:       token,
		procRoot:    "/proc",
		startedAt:   time.Now(),
		authLimiter: newAuthLimiter(),
	}
	// Controller target is derived per request, not cached here:
	// box-mcp starts before the core, and the controller port/secret
	// or config file name may change while it keeps running.
	s.controller = newControllerClient(s.controllerTarget)
	s.runner = s.defaultRunner
	s.coreUpCheck = s.coreRunning
	s.controllerHealthCheck = s.probeControllerHealth
	return s
}

func (s *Server) controllerTarget() controllerTarget {
	return deriveController(s.paths)
}

// currentControllerSecret is only for redaction; derived fresh so a
// rotated config secret is still scrubbed from output.
func (s *Server) currentControllerSecret() string {
	return deriveController(s.paths).secret
}

// refreshSettings re-reads settings.ini and hot-applies
// mcp_allow_write / mcp_allow_config_write / mcp_allow_cidrs
// (see applyHotSettings). Called before every HTTP request and
// tool call, so editing settings.ini takes effect on the next
// request without restarting MCP. If the file cannot be read,
// the previous values stay in force and ReloadWarning says so.
// mcp_enable / mcp_listen / token still need a restart.
func (s *Server) refreshSettings() {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	settings, err := parseSettingsFile(s.paths.settingsPath())
	if err != nil {
		warning := fmt.Sprintf("settings.ini 重读失败, 保留旧权限值: %v", err)
		if warning != s.cfg.ReloadWarning {
			s.cfg.ReloadWarning = warning
			log.Printf("box-mcp: %s", warning)
		}
		return
	}
	if s.cfg.applyHotSettings(settings) {
		log.Printf("box-mcp: settings 热重读 allow_write=%v allow_config_write=%v (mcp_allow_config_write=%s) reload_warning=%q",
			s.cfg.AllowWrite, s.cfg.AllowConfigWrite,
			s.cfg.ConfigWriteSetting, s.cfg.ReloadWarning)
	}
}

// cfgSnapshot returns a copy of the effective config after a hot
// reload, safe to read without holding cfgMu.
func (s *Server) cfgSnapshot() MCPConfig {
	s.refreshSettings()
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return *s.cfg
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/mcp", s.authMiddleware(http.HandlerFunc(s.handleMCP)))
	mux.Handle("/healthz", s.authMiddleware(http.HandlerFunc(s.handleHealthz)))
	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	cfg := s.cfgSnapshot()
	w.Header().Set("Content-Type", "application/json")
	out := map[string]any{
		"status": "ok", "version": mcpVersion,
		"allow_write":          cfg.AllowWrite,
		"allow_config_write":   cfg.AllowConfigWrite,
		"config_write_setting": cfg.ConfigWriteSetting,
		"uptime_seconds":       int(time.Since(s.startedAt).Seconds()),
	}
	if cfg.ConfigWriteWarning != "" {
		out["config_write_warning"] = cfg.ConfigWriteWarning
	}
	if cfg.ReloadWarning != "" {
		out["settings_reload_warning"] = cfg.ReloadWarning
	}
	_ = json.NewEncoder(w).Encode(out)
}

// --- JSON-RPC / MCP protocol ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// 8 MiB: update_config_file carries a whole config (capped at
	// 2 MiB of content) plus JSON escaping overhead.
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeRPCError(w, nil, -32700, "parse error")
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		writeRPCError(w, nil, -32600, "batch requests are not supported")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, nil, -32700, "parse error")
		return
	}
	isNotification := len(req.ID) == 0
	result, rpcErr := s.dispatch(r.Context(), &req)
	if isNotification {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if rpcErr != nil {
		writeRPCError(w, req.ID, rpcErr.Code, rpcErr.Message)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0", ID: req.ID, Result: result,
	})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0", ID: id,
		Error: &rpcError{Code: code, Message: message},
	})
}

func (s *Server) dispatch(ctx context.Context, req *rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		negotiated := supportedProtocolVersions[0]
		for _, v := range supportedProtocolVersions {
			if params.ProtocolVersion == v {
				negotiated = v
				break
			}
		}
		return map[string]any{
			"protocolVersion": negotiated,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name": "box-mcp", "version": mcpVersion,
			},
			"instructions": "Box for Root (boxproxy/box) MCP server. Read tools diagnose the proxy core; write tools require mcp_allow_write=true on the device (whole-config writes additionally require mcp_allow_config_write not set to false) and user approval on the client.",
		}, nil
	case "notifications/initialized", "notifications/cancelled":
		return nil, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": s.toolList()}, nil
	case "tools/call":
		return s.callTool(ctx, req.Params)
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
}

func (s *Server) toolList() []map[string]any {
	out := []map[string]any{}
	for _, t := range s.tools() {
		out = append(out, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.InputSchema,
			"annotations": map[string]any{
				"readOnlyHint":    !t.Write,
				"destructiveHint": t.Write,
				"openWorldHint":   false,
			},
		})
	}
	return out
}

func (s *Server) callTool(ctx context.Context, rawParams json.RawMessage) (any, *rpcError) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil || params.Name == "" {
		return nil, &rpcError{Code: -32602, Message: "invalid params: name is required"}
	}
	tool := s.findTool(params.Name)
	if tool == nil {
		return nil, &rpcError{Code: -32602, Message: "unknown tool: " + params.Name}
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}
	if tool.Write {
		cfg := s.cfgSnapshot()
		if !cfg.AllowWrite {
			return toolErrorResult(fmt.Sprintf(
				"write tool %s is disabled: set mcp_allow_write=\"true\" in /data/adb/box/settings.ini to enable (hot-reloaded, no MCP restart needed)", tool.Name)), nil
		}
		// update_config_file is exempt from this gate: with
		// allow_write=true but config_write=false it may still
		// restore the permission itself (target=settings, diff
		// limited to the mcp_allow_config_write line), enforced
		// inside toolUpdateConfigFile. Everything else, including
		// restore_config_backup, stays refused here.
		if tool.ConfigWrite && !cfg.AllowConfigWrite && tool.Name != "update_config_file" {
			return toolErrorResult(fmt.Sprintf(
				"config write tool %s is disabled: mcp_allow_config_write=\"false\" in /data/adb/box/settings.ini keeps operational write tools but refuses whole-config writes; set it to \"inherit\" or \"true\" to enable (hot-reloaded, no MCP restart needed)", tool.Name)), nil
		}
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		start := time.Now()
		result, err := tool.Run(ctx, params.Arguments)
		s.auditWrite(tool.Name, params.Arguments, err, time.Since(start))
		if err != nil {
			return toolErrorResult(err.Error()), nil
		}
		return toolOKResult(result), nil
	}
	result, err := tool.Run(ctx, params.Arguments)
	if err != nil {
		return toolErrorResult(err.Error()), nil
	}
	return toolOKResult(result), nil
}

func toolOKResult(result any) map[string]any {
	text, _ := json.MarshalIndent(result, "", "  ")
	out := map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(text)}},
		"isError": false,
	}
	if _, isMap := result.(map[string]any); isMap {
		out["structuredContent"] = result
	}
	return out
}

func toolErrorResult(message string) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": message}},
		"isError": true,
	}
}

func cloneArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	return out
}

// --- audit log ---

func (s *Server) auditLine(line string) {
	// Serialized so size rotation (rename) cannot interleave with
	// a concurrent append; see logrotate.go.
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	_ = os.MkdirAll(s.paths.runDir(), 0o755)
	rotateLogRename(s.paths.auditPath())
	f, err := os.OpenFile(s.paths.auditPath(),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}

func (s *Server) auditWrite(tool string, args map[string]any, runErr error, dur time.Duration) {
	// Never log config content (update_config_file): record only its
	// size and hash. The detailed config-write audit line is written
	// by the tool itself.
	if content, ok := args["content"].(string); ok {
		args = cloneArgs(args)
		args["content"] = fmt.Sprintf("<%d bytes sha256:%s>", len(content), sha256Hex([]byte(content)))
	}
	argsJSON, _ := json.Marshal(args)
	status := "ok"
	if runErr != nil {
		status = "error: " + runErr.Error()
	}
	line := fmt.Sprintf("%s write tool=%s args=%s result=%s duration_ms=%d",
		time.Now().Format(time.RFC3339), tool,
		redactText(string(argsJSON), s.token, s.currentControllerSecret()),
		redactText(status, s.token, s.currentControllerSecret()),
		dur.Milliseconds())
	s.auditLine(line)
}

func (s *Server) auditAuthFailure(r *http.Request, reason string) {
	line := fmt.Sprintf("%s auth-failure remote=%s reason=%s path=%s",
		time.Now().Format(time.RFC3339), r.RemoteAddr, reason,
		filepath.Clean(r.URL.Path))
	s.auditLine(line)
}
