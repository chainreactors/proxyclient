package proxyclient

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	httpProxy "github.com/chainreactors/proxyclient/http"
	socksProxy "github.com/chainreactors/proxyclient/socks"
)

var builtinSchemeInitOnce sync.Once

func init() {
	InitBuiltinSchemes()
}

// InitBuiltinSchemes registers the built-in proxy dialer factories.
// It is safe to call multiple times and is useful for runtimes where
// package init ordering/state may be unreliable (e.g. some WASM targets).
func InitBuiltinSchemes() {
	builtinSchemeInitOnce.Do(func() {
		RegisterScheme("DIRECT", newDirectProxyClient)
		RegisterScheme("REJECT", newRejectProxyClient)
		RegisterScheme("SOCKS", newSocksProxyClient)
		RegisterScheme("SOCKS4", newSocksProxyClient)
		RegisterScheme("SOCKS4A", newSocksProxyClient)
		RegisterScheme("SOCKS5", newSocksProxyClient)
		RegisterScheme("SOCKS5+TLS", newSocksProxyClient)
		RegisterScheme("HTTP", newHTTPProxyClient)
		RegisterScheme("HTTPS", newHTTPProxyClient)
	})
}

func newDirectProxyClient(proxy *url.URL, _ Dial) (dial Dial, err error) {
	dial = (&net.Dialer{}).DialContext
	if timeout, _ := time.ParseDuration(proxy.Query().Get("timeout")); timeout != 0 {
		dial = DialWithTimeout(timeout)
	}
	return
}

func newRejectProxyClient(proxy *url.URL, _ Dial) (dial Dial, err error) {
	dialErr := errors.New("reject dial")
	dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, dialErr
	}
	if try, _ := strconv.ParseInt(proxy.Query().Get("try-to-blackhole"), 10, 8); try > 0 {
		attempt := int64(0)
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			attempt++
			if attempt > try {
				return blackholeConn{}, nil
			}
			return nil, dialErr
		}
	}
	return
}

func newHTTPProxyClient(proxy *url.URL, upstreamDial Dial) (dial Dial, err error) {
	tlsConfig, err := tlsConfigByProxyURL(proxy)
	if err != nil {
		return
	}
	client := httpProxy.Client{
		Proxy:        *proxy,
		TLSConfig:    tlsConfig,
		UpstreamDial: upstreamDial,
	}
	dial = Dial(client.Dial).TCPOnly
	return
}

func newSocksProxyClient(proxy *url.URL, upstreamDial Dial) (dial Dial, err error) {
	tlsConfig, err := tlsConfigByProxyURL(proxy)
	if err != nil {
		return
	}
	conf := &socksProxy.SOCKSConf{
		TLSConfig: tlsConfig,
		Dial:      upstreamDial,
	}
	client, err := socksProxy.NewClient(proxy, conf)
	if err != nil {
		return
	}
	dial = Dial(client.Dial)
	switch strings.ToUpper(proxy.Scheme) {
	case "SOCKS", "SOCKS4", "SOCKS4A":
		dial = dial.TCPOnly
	}
	return
}
