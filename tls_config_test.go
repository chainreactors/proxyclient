package proxyclient

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestNewClientRejectsUnusableTLSCAFile(t *testing.T) {
	dir := t.TempDir()
	invalid := filepath.Join(dir, "invalid.pem")
	if err := os.WriteFile(invalid, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, caFile := range []string{filepath.Join(dir, "missing.pem"), invalid} {
		for _, scheme := range []string{"https", "socks5+tls"} {
			proxy, err := url.Parse(scheme + "://127.0.0.1:8443?tls-ca-file=" + url.QueryEscape(caFile))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewClient(proxy); err == nil {
				t.Fatalf("%s with tls-ca-file %s: expected NewClient error", scheme, filepath.Base(caFile))
			}
		}
	}
}

func TestHTTPSProxyVerifiesHostWithoutPort(t *testing.T) {
	proxyServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\ntunnel-ok")
	}))
	proxyServer.StartTLS()
	defer proxyServer.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxyServer.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, err := url.Parse("https://" + proxyServer.Listener.Addr().String() + "?tls-ca-file=" + url.QueryEscape(caFile))
	if err != nil {
		t.Fatal(err)
	}
	dial, err := NewClient(proxy)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("dial through HTTPS proxy on a non-default port: %v", err)
	}
	defer conn.Close()
	body, err := io.ReadAll(conn)
	if err != nil || string(body) != "tunnel-ok" {
		t.Fatalf("unexpected tunnel data %q, err %v", body, err)
	}
}
