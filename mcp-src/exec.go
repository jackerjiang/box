package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// commandRunner executes a fixed argv (never through a shell) and
// returns combined output. It is a field on Server so tests can inject
// a mock instead of running Android scripts.
type commandRunner func(ctx context.Context, path string, args ...string) (string, error)

func (s *Server) defaultRunner(ctx context.Context, path string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	// Own process group per script (mcp37): the shell global lock
	// treats same-pgid as nested reentry, so concurrent MCP write
	// tools must not share the daemon's pgid or they'd bypass it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Dir = s.paths.BoxDir
	cmd.Env = []string{
		"PATH=/data/adb/magisk:/data/adb/ksu/bin:/data/adb/ap/bin:/system/bin:/usr/bin:/bin",
		"HOME=" + s.paths.BoxDir,
		// So xray/v2fly config validation finds geo assets.
		"XRAY_LOCATION_ASSET=" + filepath.Join(s.paths.BoxDir, "xray"),
		"V2RAY_LOCATION_ASSET=" + filepath.Join(s.paths.BoxDir, "v2fly"),
	}
	out, err := cmd.CombinedOutput()
	text := truncateOutput(string(out), 64<<10)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return text, fmt.Errorf("command timed out: %s %s", path, strings.Join(args, " "))
		}
		return text, fmt.Errorf("command failed: %s %s: %w", path, strings.Join(args, " "), err)
	}
	return text, nil
}

// runFixed runs one fixed argv (never through a shell) with a timeout
// and redacts secrets from the output.
func (s *Server) runFixed(ctx context.Context, timeout time.Duration, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := s.runner(ctx, path, args...)
	out = redactText(out, s.token, s.currentControllerSecret())
	return out, err
}

// runScript runs one of the whitelisted Box scripts with fixed arguments.
func (s *Server) runScript(ctx context.Context, timeout time.Duration, script string, args ...string) (string, error) {
	switch script {
	case "box.service", "box.iptables", "box.tool":
	default:
		return "", fmt.Errorf("script not whitelisted: %s", script)
	}
	path := s.paths.ScriptsDir + string(os.PathSeparator) + script
	return s.runFixed(ctx, timeout, path, args...)
}
