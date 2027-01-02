// mihomo-mcp is the MCP server for Mihomo for Root.
// It runs as root on the Android device, independent of the proxy core,
// and exposes whitelisted diagnostic/maintenance tools over Streamable
// HTTP with Bearer-token auth and a source-CIDR allowlist.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(log.LstdFlags)
	paths := loadPaths()

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-gen-token", "gen-token":
			token, err := ensureSecretFile(paths.tokenPath())
			if err != nil {
				fmt.Fprintf(os.Stderr, "mihomo-mcp: %v\n", err)
				os.Exit(1)
			}
			fmt.Println(token)
			return
		case "-version", "version":
			fmt.Printf("mihomo-mcp %s (%s)\n", mcpVersion, buildCommit)
			return
		default:
			fmt.Fprintf(os.Stderr, "usage: mihomo-mcp [-gen-token|-version]\n")
			os.Exit(2)
		}
	}

	settings, err := parseSettingsFile(paths.settingsPath())
	if err != nil {
		log.Fatalf("mihomo-mcp: read settings.ini: %v", err)
	}
	cfg, err := mcpConfigFromSettings(settings)
	if err != nil {
		log.Fatalf("mihomo-mcp: %v", err)
	}
	if !cfg.Enable {
		log.Printf("mihomo-mcp: mcp_enable is not true, exiting")
		return
	}
	// MIHOMO_MCP_LISTEN overrides settings for local tests only.
	if v := os.Getenv("MIHOMO_MCP_LISTEN"); v != "" {
		cfg.Listen = v
	}
	token, err := ensureSecretFile(paths.tokenPath())
	if err != nil {
		log.Fatalf("mihomo-mcp: token: %v", err)
	}
	server := newServer(paths, cfg, token)
	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go server.logRotationLoop(ctx)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("mihomo-mcp %s (%s) listening on %s allow_write=%v allow_config_write=%v (mcp_allow_config_write=%s)",
		mcpVersion, buildCommit, cfg.Listen, cfg.AllowWrite, cfg.AllowConfigWrite, cfg.ConfigWriteSetting)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "mihomo-mcp: %v\n", err)
		os.Exit(1)
	}
}
