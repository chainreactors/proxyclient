package socksproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"
)

func serveProxyConns(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

func readAfterReply(c net.Conn) (int, error) {
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	return c.Read(make([]byte, 64))
}

func newTestSocks5Client(t *testing.T, rawURL string) *Socks5Client {
	t.Helper()
	proxyURL, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return &Socks5Client{
		proxy:     proxyURL,
		conf:      &SOCKSConf{Dial: (&net.Dialer{}).DialContext},
		tlsConfig: &tls.Config{ServerName: "example.com"},
	}
}

func TestSocks5DialReturnsPasswordRejection(t *testing.T) {
	type observed struct {
		n   int
		err error
	}
	afterReject := make(chan observed, 1)
	addr := serveProxyConns(t, func(c net.Conn) {
		if _, err := io.ReadFull(c, make([]byte, 3)); err != nil {
			return
		}
		c.Write([]byte{socks5version, socks5AuthMethodPassword})
		if _, err := io.ReadFull(c, make([]byte, 1+1+len("user")+1+len("wrong"))); err != nil {
			return
		}
		c.Write([]byte{1, 1})
		n, err := readAfterReply(c)
		afterReject <- observed{n, err}
	})

	conn, err := newTestSocks5Client(t, "socks5://user:wrong@"+addr).Dial(context.Background(), "tcp", "example.com:80")
	if !errors.Is(err, ErrSOCKS5AuthFailed) {
		t.Fatalf("expected ErrSOCKS5AuthFailed, got %v", err)
	}
	if conn != nil {
		t.Fatalf("expected nil conn after rejection, got %T", conn)
	}
	if got := <-afterReject; got.n != 0 || got.err != io.EOF {
		t.Fatalf("proxy should see the connection closed without a CONNECT request, got %d bytes, err %v", got.n, got.err)
	}
}

func TestSocks5DialClosesProxyConnOnHandshakeFailure(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			closed := make(chan error, 1)
			addr := serveProxyConns(t, func(c net.Conn) {
				if _, err := io.ReadFull(c, make([]byte, 3)); err != nil {
					return
				}
				c.Write([]byte{socks4version, socks5AuthMethodNoRequired})
				_, err := readAfterReply(c)
				closed <- err
			})

			conn, err := newTestSocks5Client(t, "socks5://"+addr).Dial(context.Background(), network, "example.com:80")
			if err == nil {
				t.Fatal("expected handshake error")
			}
			if conn != nil {
				t.Fatalf("expected nil conn on handshake error, got %T", conn)
			}
			if got := <-closed; got != io.EOF {
				t.Fatalf("proxy connection left open after failed handshake: %v", got)
			}
		})
	}
}

func TestSocks5DialHonorsContextDuringHandshake(t *testing.T) {
	cases := []struct {
		name   string
		scheme string
		ctx    func() (context.Context, context.CancelFunc)
	}{
		{"deadline", "socks5", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 300*time.Millisecond)
		}},
		{"cancel", "socks5", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(300*time.Millisecond, cancel)
			return ctx, cancel
		}},
		{"tls deadline", "socks5+tls", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 300*time.Millisecond)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveProxyConns(t, func(c net.Conn) { io.Copy(io.Discard, c) })
			client := newTestSocks5Client(t, tc.scheme+"://"+addr)
			ctx, cancel := tc.ctx()
			defer cancel()

			type result struct {
				conn net.Conn
				err  error
			}
			done := make(chan result, 1)
			go func() {
				conn, err := client.Dial(ctx, "tcp", "example.com:80")
				done <- result{conn, err}
			}()
			select {
			case got := <-done:
				if got.err == nil || got.conn != nil {
					t.Fatalf("expected error and nil conn, got conn=%v err=%v", got.conn, got.err)
				}
			case <-time.After(time.Second):
				t.Fatal("Dial still blocked on a silent proxy after the context ended")
			}
		})
	}
}

func TestSocks5TunnelOutlivesDialContext(t *testing.T) {
	echoLn := startTCPEchoServer(t)
	defer echoLn.Close()
	proxyLn := startSocks5Server(t)
	defer proxyLn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	conn, err := newTestSocks5Client(t, "socks5://"+proxyLn.Addr().String()).Dial(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	<-ctx.Done()
	time.Sleep(50 * time.Millisecond)

	msg := []byte("after dial context")
	if _, err = conn.Write(msg); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err = io.ReadFull(conn, buf); err != nil {
		t.Fatalf("tunnel stopped working after the dial context ended: %v", err)
	}
}

func TestSocks5TLSHandshakeSendsPassword(t *testing.T) {
	for _, selected := range []byte{socks5AuthMethodTLSPassword, socks5AuthMethodPassword} {
		t.Run(fmt.Sprintf("server selects %#x", selected), func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			type observed struct {
				offered []byte
				auth    []byte
				err     error
			}
			got := make(chan observed, 1)
			go func() {
				var o observed
				defer func() { got <- o }()
				server.SetDeadline(time.Now().Add(2 * time.Second))
				o.offered = make([]byte, 3)
				if _, o.err = io.ReadFull(server, o.offered); o.err != nil {
					return
				}
				server.Write([]byte{socks5version, selected})
				o.auth = make([]byte, 1+1+len("user")+1+len("pass"))
				if _, o.err = io.ReadFull(server, o.auth); o.err != nil {
					return
				}
				server.Write([]byte{1, 0})
			}()

			err := newTestSocks5Client(t, "socks5+tls://user:pass@127.0.0.1:1080").handshake(client)
			o := <-got
			if err != nil {
				t.Fatalf("handshake failed: %v", err)
			}
			if o.err != nil {
				t.Fatalf("proxy did not receive the password sub-negotiation: %v", o.err)
			}
			if want := []byte{socks5version, 1, socks5AuthMethodTLSPassword}; !bytes.Equal(o.offered, want) {
				t.Fatalf("offered methods %x, want %x", o.offered, want)
			}
			if want := append(append(append([]byte{1, 4}, "user"...), 4), "pass"...); !bytes.Equal(o.auth, want) {
				t.Fatalf("auth request %x, want %x", o.auth, want)
			}
		})
	}
}

func TestSocks5HandshakeRejectsNoAcceptableMethod(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	after := make(chan int, 1)
	go func() {
		defer server.Close()
		if _, err := io.ReadFull(server, make([]byte, 3)); err != nil {
			after <- -1
			return
		}
		server.Write([]byte{socks5version, socks5AuthMethodNoAcceptable})
		server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _ := server.Read(make([]byte, 64))
		after <- n
	}()

	err := newTestSocks5Client(t, "socks5://user:pass@127.0.0.1:1080").handshake(client)
	if !errors.Is(err, errAuthMethodNotSupported) {
		t.Fatalf("expected errAuthMethodNotSupported, got %v", err)
	}
	if n := <-after; n != 0 {
		t.Fatalf("client kept talking after the proxy refused every method: %d bytes", n)
	}
}
