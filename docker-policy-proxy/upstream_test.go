package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestDialUpstreamFallsBackPastStaleSocket(t *testing.T) {
	tmpDir := t.TempDir()
	deadSock := filepath.Join(tmpDir, "dead.sock")
	liveSock := filepath.Join(tmpDir, "live.sock")

	// Create a stale Unix socket file by listening and closing without removing the file.
	deadLn, err := net.Listen("unix", deadSock)
	if err != nil {
		t.Fatalf("listen deadSock: %v", err)
	}
	// Detach from file cleanup by duplicating or using syscall? net.Listener.Close removes the path in Go,
	// so create a dead socket via a closed listener's path or re-create a stale socket via net.ListenUnix + File().
	f, err := deadLn.(*net.UnixListener).File()
	if err != nil {
		_ = deadLn.Close()
		t.Fatalf("deadLn.File: %v", err)
	}
	// Closing deadLn unlinks deadSock only if SetUnlinkOnClose(true); disable it so deadSock remains on disk.
	deadLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = deadLn.Close()
	_ = f.Close()

	liveLn, err := net.Listen("unix", liveSock)
	if err != nil {
		t.Fatalf("listen liveSock: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		}),
	}
	go func() { _ = srv.Serve(liveLn) }()
	defer func() {
		_ = srv.Close()
		_ = os.Remove(deadSock)
	}()

	pp := NewPolicyProxy("", &Policy{Enabled: true}, log.New(io.Discard, "", 0))
	defer pp.Close()
	cands := []string{deadSock, liveSock}
	pp.upstreamCandidates.Store(&cands)

	req := httptest.NewRequest(http.MethodGet, "http://docker/_ping", nil)
	rec := httptest.NewRecorder()
	pp.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK via fallback socket, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "OK" {
		t.Fatalf("unexpected body %q", rec.Body.String())
	}
}

func TestEventWatchLoopExponentialBackoff(t *testing.T) {
	tmpDir := t.TempDir()
	sock := filepath.Join(tmpDir, "events.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var hits atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/events" {
				hits.Add(1)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	pp := NewPolicyProxy(sock, &Policy{Enabled: true}, log.New(io.Discard, "", 0))
	pp.eventBackoffInitial.Store(int64(20 * time.Millisecond))
	pp.eventBackoffMax.Store(int64(160 * time.Millisecond))
	pp.bindManager.Track("cid-1", "test", []string{"/tmp/bind-1"})
	pp.wakeReconciler()

	time.Sleep(190 * time.Millisecond)
	pp.Close()

	got := hits.Load()
	// With 20ms -> 40ms -> 80ms -> 160ms backoff over 190ms, retries stay bounded (<= 5),
	// whereas a fixed 20ms loop would hit ~9-10 times.
	if got < 2 || got > 6 {
		t.Fatalf("expected 2..6 backoff-throttled attempts in 190ms, got %d", got)
	}
}
