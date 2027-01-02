package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// controllerClient talks to the mihomo Clash-compatible API,
// authenticating with the config/lockdown secret if present. The target
// is re-derived on every call (resolve), so controller port/secret or
// config-file changes take effect without restarting mihomo-mcp.
type controllerClient struct {
	resolve func() controllerTarget
	http    *http.Client
	// attemptTimeout bounds each candidate address separately.
	attemptTimeout time.Duration
}

func newControllerClient(resolve func() controllerTarget) *controllerClient {
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		// A local controller answers in milliseconds; a hung one
		// (e.g. its LAN-IP address captured by tproxy) must fail
		// fast enough to try the loopback candidate.
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		// The controller is on this device: never route it through
		// http_proxy/https_proxy from the environment. mihomo-mcp may be
		// (re)started from a shell where the user exported a proxy
		// (e.g. the tailscaled login workaround), and Go's default
		// ProxyFromEnvironment would then send controller requests to
		// the proxy core instead of the controller.
		Proxy: nil,
		// external-controller-tls normally uses a self-signed cert;
		// this is a loopback/local endpoint still gated by the secret.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	return &controllerClient{
		resolve:        resolve,
		http:           &http.Client{Timeout: 15 * time.Second, Transport: transport},
		attemptTimeout: 6 * time.Second,
	}
}

// target exposes the current derivation for diagnostics (get_overview).
func (c *controllerClient) target() controllerTarget {
	return c.resolve()
}

// candidateBaseURLs returns the addresses to try, in order. When the
// configured controller host is a specific non-loopback IP (a LAN
// address the panel uses), loopback on the same port goes first:
// dialing the device's own LAN IP from on-device can be captured by
// Mihomo's tproxy MIHOMO_LOCAL chain and hang, while 127.0.0.1 bypasses it.
// If the controller is bound only to that LAN IP, loopback refuses
// fast and the configured address is tried next.
func candidateBaseURLs(baseURL string) []string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return []string{baseURL}
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return []string{baseURL}
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return []string{baseURL}
	}
	loop := *u
	loop.Host = net.JoinHostPort("127.0.0.1", port)
	return []string{loop.String(), baseURL}
}

func (c *controllerClient) do(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	return c.doTimeout(ctx, method, path, body, c.attemptTimeout)
}

// doTimeout is do with a per-candidate budget override, for calls that
// legitimately take longer than a local probe (provider update
// downloads a subscription, DNS query may wait on upstreams).
func (c *controllerClient) doTimeout(ctx context.Context, method, path string, body any, attemptTimeout time.Duration) (json.RawMessage, error) {
	target := c.resolve()
	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	// Detach from the MCP request context: it is canceled when the
	// MCP client half-closes or disconnects (busybox nc shutdowns its
	// write side right after sending), which aborted the controller
	// probe with "context canceled" on-device even though the
	// overview response itself was still delivered. The controller
	// call gets its own bounded budget instead.
	base := context.WithoutCancel(ctx)
	// http.Client.Timeout caps the whole request; clone the client
	// when this call's budget exceeds the default probe budget.
	client := c.http
	if attemptTimeout+5*time.Second > client.Timeout {
		clone := *client
		clone.Timeout = attemptTimeout + 5*time.Second
		client = &clone
	}
	var lastErr error
	for _, baseURL := range candidateBaseURLs(target.baseURL) {
		attemptCtx, cancel := context.WithTimeout(base, attemptTimeout)
		start := time.Now()
		raw, err, retryable := c.doOnce(attemptCtx, client, target, baseURL, method, path, data)
		elapsed := time.Since(start).Round(time.Millisecond)
		cancel()
		if err == nil {
			return raw, nil
		}
		lastErr = fmt.Errorf("%w (elapsed %s, budget %s)", err, elapsed, attemptTimeout)
		if !retryable {
			break
		}
	}
	return nil, lastErr
}

// doOnce performs one attempt. retryable reports whether another
// candidate address may succeed (transport failure before/without a
// response); HTTP status errors are final.
func (c *controllerClient) doOnce(ctx context.Context, client *http.Client, target controllerTarget, baseURL, method, path string, data []byte) (json.RawMessage, error, bool) {
	var reader io.Reader
	if data != nil {
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, reader)
	if err != nil {
		return nil, fmt.Errorf("controller %s (%s): bad request: %w",
			target.displayAddr(), target.source, err), false
	}
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if target.secret != "" {
		req.Header.Set("Authorization", "Bearer "+target.secret)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("controller %s (%s) %s %s failed: %s",
			target.displayAddr(), target.source, method, path,
			classifyControllerError(err)), true
	}
	defer resp.Body.Close()
	respData, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("controller %s (%s) %s %s failed: %s",
			target.displayAddr(), target.source, method, path,
			classifyControllerError(err)), true
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		class := fmt.Sprintf("http-%d", resp.StatusCode)
		if resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden {
			class = fmt.Sprintf("http-%d unauthorized（secret 不匹配或未设置）", resp.StatusCode)
		}
		return nil, fmt.Errorf("controller %s (%s) %s %s failed: %s: %s",
			target.displayAddr(), target.source, method, path, class,
			truncateOutput(strings.TrimSpace(string(respData)), 512)), false
	}
	if len(bytes.TrimSpace(respData)) == 0 {
		return json.RawMessage(`{}`), nil, false
	}
	return json.RawMessage(respData), nil, false
}

// classifyControllerError reduces a transport error to a stable class
// (connection-refused / timeout / dns / tls / ...) so a device report
// is self-explaining without raw dial strings. No secret material is
// ever included.
func classifyControllerError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled（请求上下文被取消）"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection-refused（该地址无监听：端口不对或核心未启动）"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection-reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "host-unreachable"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns-error"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "tls:"), strings.Contains(msg, "certificate"):
		return "tls-error"
	case strings.Contains(msg, "connection refused"):
		return "connection-refused（该地址无监听：端口不对或核心未启动）"
	case strings.Contains(msg, "context canceled"):
		return "canceled（请求上下文被取消）"
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "deadline exceeded"),
		strings.Contains(msg, "Client.Timeout"):
		return "timeout"
	case strings.Contains(msg, "no such host"):
		return "dns-error"
	case strings.Contains(msg, "EOF"):
		return "eof（对方直接断开，常见于协议不匹配，如对 TLS 端口发明文 HTTP）"
	}
	// Strip the url.Error wrapper (it embeds the full URL) if present.
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err.Error()
	}
	return msg
}

func (c *controllerClient) get(ctx context.Context, path string) (json.RawMessage, error) {
	return c.do(ctx, http.MethodGet, path, nil)
}

func escapeSegment(s string) string {
	return url.PathEscape(s)
}
