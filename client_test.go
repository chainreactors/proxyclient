package proxyclient

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	httpProxy "github.com/chainreactors/proxyclient/http"
)

func TestDialNilGuard(t *testing.T) {
	var d Dial
	if _, err := d.Dial("tcp", "127.0.0.1:1"); !errors.Is(err, ErrNilDial) {
		t.Fatalf("expected ErrNilDial, got %v", err)
	}
}

func TestInitBuiltinSchemes_Idempotent(t *testing.T) {
	InitBuiltinSchemes()
	InitBuiltinSchemes()

	proxy, err := url.Parse("direct://")
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}

	d, err := NewClient(proxy)
	if err != nil {
		t.Fatalf("NewClient(direct) failed: %v", err)
	}
	if d == nil {
		t.Fatal("expected non-nil dialer")
	}
}

func TestHTTPProxyConnectFailureCarriesStatus(t *testing.T) {
	cases := []struct {
		name       string
		response   string
		statusCode int
		retryAfter string
		message    string
	}{
		{
			name:       "too many requests",
			response:   "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\n\r\n",
			statusCode: http.StatusTooManyRequests,
			retryAfter: "3",
			message:    "proxy CONNECT failed: 429 Too Many Requests",
		},
		{
			name:       "service unavailable",
			response:   "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
			statusCode: http.StatusServiceUnavailable,
			message:    "proxy CONNECT failed: 503 Service Unavailable",
		},
		{
			name:       "proxy authentication required",
			response:   "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
			statusCode: http.StatusProxyAuthRequired,
			message:    "proxy CONNECT failed: 407 Proxy Authentication Required",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				_, _ = io.WriteString(conn, tc.response)
			}()

			dial, err := NewClient(&url.URL{Scheme: "http", Host: listener.Addr().String()})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dial.DialContext(context.Background(), "tcp", "target.test:443")
			if conn != nil {
				conn.Close()
				t.Fatal("dial returned a connection for a rejected CONNECT request")
			}

			var connectErr *httpProxy.ConnectError
			if !errors.As(err, &connectErr) {
				t.Fatalf("error %v (%T) is not a *ConnectError", err, err)
			}
			var statusErr interface {
				ProxyStatusCode() int
				ProxyRetryAfter() string
			}
			if !errors.As(err, &statusErr) {
				t.Fatalf("error %v does not expose the proxy status", err)
			}
			if got := statusErr.ProxyStatusCode(); got != tc.statusCode {
				t.Fatalf("ProxyStatusCode() = %d, want %d", got, tc.statusCode)
			}
			if got := statusErr.ProxyRetryAfter(); got != tc.retryAfter {
				t.Fatalf("ProxyRetryAfter() = %q, want %q", got, tc.retryAfter)
			}
			if got := err.Error(); got != tc.message {
				t.Fatalf("Error() = %q, want %q", got, tc.message)
			}
		})
	}
}
