package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func probeClient(baseURL string) *controllerClient {
	return newControllerClient(func() controllerTarget {
		return controllerTarget{baseURL: baseURL, secret: "s3cret", source: "config:test"}
	})
}

// Regression: on-device get_overview reported controller_ok=false with
// "context canceled" while the panel worked. The MCP request context
// is canceled when the client half-closes (busybox nc) or disconnects;
// the controller probe must not inherit that cancellation.
func TestControllerProbeSurvivesParentCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond) // slower than the cancel below
		fmt.Fprint(w, `{"version":"1.0"}`)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	raw, err := probeClient(srv.URL).get(ctx, "/version")
	if err != nil {
		t.Fatalf("probe failed after parent cancel: %v", err)
	}
	if !strings.Contains(string(raw), `"version"`) {
		t.Fatalf("unexpected body: %s", raw)
	}
}

// A hanging controller must fail as a classified timeout carrying the
// elapsed time and budget, bounded by attemptTimeout.
func TestControllerProbeHangingTimesOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	client := probeClient(srv.URL)
	client.attemptTimeout = 400 * time.Millisecond
	start := time.Now()
	_, err := client.get(context.Background(), "/version")
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("probe not bounded: %s", elapsed)
	}
	for _, want := range []string{"timeout", "elapsed", "budget 400ms"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error leaks secret: %v", err)
	}
}

// Configured controller host is a LAN IP (panel address) but the
// controller also listens on loopback: loopback candidate must win
// without ever dialing the unroutable LAN address. 192.0.2.1 is
// TEST-NET-1, guaranteed not to answer.
func TestControllerProbeLANIPFallsBackToLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":"lan"}`)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	client := probeClient("http://192.0.2.1:" + port)
	client.attemptTimeout = 2 * time.Second
	start := time.Now()
	raw, err := client.get(context.Background(), "/version")
	if err != nil {
		t.Fatalf("loopback fallback failed: %v", err)
	}
	if !strings.Contains(string(raw), `"lan"`) {
		t.Fatalf("unexpected body: %s", raw)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("loopback should be tried first, took %s", elapsed)
	}
}

func TestCandidateBaseURLs(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"http://127.0.0.1:19090", []string{"http://127.0.0.1:19090"}},
		{"http://192.168.1.5:19090", []string{"http://127.0.0.1:19090", "http://192.168.1.5:19090"}},
		{"https://[fd00::5]:19090", []string{"https://127.0.0.1:19090", "https://[fd00::5]:19090"}},
		{"http://localhost:19090", []string{"http://localhost:19090"}},
	} {
		got := candidateBaseURLs(tc.in)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("candidateBaseURLs(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestClassifyCanceled(t *testing.T) {
	if got := classifyControllerError(context.Canceled); !strings.HasPrefix(got, "canceled") {
		t.Fatalf("classify(context.Canceled) = %q", got)
	}
}
