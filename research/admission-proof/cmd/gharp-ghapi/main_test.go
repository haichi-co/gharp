package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The manager's reads must not depend on the fallback timer. The only request
// made here is one the mediator refuses by itself, so GitHub is not called.
func TestServesWhenTheTimerCannotOpenItsState(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keyFile := file("app.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	allowlist := file("allowlist.json", []byte(`{"appId":1,"orgs":[],"repos":[]}`))
	config := file("fallback.toml", []byte("dry_run = true\n"))

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	probe.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &logBuffer{}
	done := make(chan error, 1)
	go func() {
		// A directory cannot be opened as the state file.
		done <- run(ctx, []string{"-allowlist", allowlist, "-listen", address, "-key-file", keyFile,
			"-fallback-config", config, "-fallback-state", dir}, logs)
	}()

	status := 0
	for deadline := time.Now().Add(10 * time.Second); status == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("the mediator stopped: %v", err)
		default:
		}
		if resp, err := http.Get("http://" + address + "/nothing"); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			status = resp.StatusCode
		}
	}
	if status != http.StatusForbidden {
		t.Errorf("status %d", status)
	}
	if !strings.Contains(logs.String(), "fallback timer is off") {
		t.Error(logs.String())
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
