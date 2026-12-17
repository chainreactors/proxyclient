package socksproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

type Socks5Client struct {
	proxy     *url.URL
	conf      *SOCKSConf
	tlsConfig *tls.Config
}

func (c *Socks5Client) Dial(ctx context.Context, network, address string) (remoteConn net.Conn, err error) {
	host, port, err := splitHostPort(address)
	if err != nil {
		return
	}
	targetAddr := &socks5Addr{
		addrType: socks5AddressTypeFQDN,
		addr:     append([]byte{byte(len(host))}, host...),
		port:     port,
	}
	request := &socks5Request{
		version:    socks5version,
		socks5Addr: targetAddr,
	}
	if request.command, err = c.commandByNetwork(network); err != nil {
		return
	}

	// For UDP ASSOCIATE, DST.ADDR in the request indicates the client's expected
	// source address for UDP packets, NOT the target. Use 0.0.0.0:0 per RFC 1928
	// to indicate "any". The actual target is specified per-datagram in the UDP header.
	if request.command == commandUDPAssociate {
		request.socks5Addr = &socks5Addr{
			addrType: socks5AddressTypeIPv4,
			addr:     net.IPv4zero.To4(),
			port:     []byte{0, 0},
		}
	}

	// SOCKS5 control connection is always TCP, regardless of the requested network.
	proxyConn, err := c.conf.Dial(ctx, "tcp", c.proxy.Host)
	if err != nil {
		return
	}
	defer func() {
		if err != nil {
			proxyConn.Close()
			remoteConn = nil
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		proxyConn.SetDeadline(deadline)
	}
	canceled := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		proxyConn.SetDeadline(time.Unix(1, 0))
		close(canceled)
	})
	defer func() {
		if !stopCancel() {
			<-canceled
			err = ctx.Err()
		}
		proxyConn.SetDeadline(time.Time{})
	}()

	remoteConn = proxyConn
	if c.isTLS() {
		tlsConn := tls.Client(proxyConn, c.tlsConfig)
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			return
		}
		remoteConn = tlsConn
	}
	if err = c.handshake(remoteConn); err != nil {
		return
	}
	if _, err = remoteConn.Write(request.ToPacket()); err != nil {
		return
	}
	switch request.command {
	case commandConnect:
		err = c.handleConnect(remoteConn)
	case commandUDPAssociate:
		remoteConn, err = c.handleUDPAssociate(remoteConn, targetAddr)
	}
	return
}

func (c *Socks5Client) handshake(conn net.Conn) (err error) {
	method := socks5AuthMethodNoRequired
	if c.proxy.User != nil && c.proxy.User.Username() != "" {
		method = socks5AuthMethodPassword
	}
	if c.isTLS() {
		method += 0x80
	}
	request := &socks5InitialRequest{
		version: socks5version,
		methods: []byte{method},
	}

	if _, err = conn.Write(request.ToPacket()); err != nil {
		return
	}

	reader := bufio.NewReader(conn)
	version, err := reader.ReadByte()
	if err != nil {
		return
	}
	if version != socks5version {
		return errVersionError
	}
	auth, err := reader.ReadByte()
	if err != nil {
		return
	}
	wantPassword := method == socks5AuthMethodPassword || method == socks5AuthMethodTLSPassword
	switch auth {
	case socks5AuthMethodPassword, socks5AuthMethodTLSPassword:
		if !wantPassword {
			return errors.New("socks method negotiation failed.")
		}
		var passed bool
		if passed, err = c.passwordAuth(conn); err == nil && !passed {
			err = ErrSOCKS5AuthFailed
		}
	case socks5AuthMethodNoRequired, socks5AuthMethodTLSNoRequired:
	case socks5AuthMethodNoAcceptable:
		err = errAuthMethodNotSupported
	default:
		err = errors.New("socks method negotiation failed.")
	}
	return
}

func (c *Socks5Client) passwordAuth(conn net.Conn) (bool, error) {
	username := c.proxy.User.Username()
	password, _ := c.proxy.User.Password()
	request := []byte{1}
	request = append(request, byte(len(username)))
	request = append(request, []byte(username)...)
	request = append(request, byte(len(password)))
	request = append(request, []byte(password)...)
	if _, err := conn.Write(request); err != nil {
		return false, err
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(conn, response); err != nil {
		return false, err
	}
	if response[0] != 0x01 {
		return false, errors.New("unexpected auth")
	}
	return response[1] == 0, nil
}

func (c *Socks5Client) commandByNetwork(network string) (command byte, err error) {
	switch strings.ToLower(network) {
	case "tcp", "tcp4", "tcp6":
		command = commandConnect
		return
	case "udp", "udp4", "udp6":
		command = commandUDPAssociate
		return
	default:
		err = errCommandNotSupported
		return
	}
}

func (c *Socks5Client) handleConnect(conn net.Conn) (err error) {
	reader := bufio.NewReader(conn)
	version, err := reader.ReadByte()
	if err != nil {
		return
	}
	if version != socks5version {
		return errVersionError
	}
	status, err := reader.ReadByte()
	if err != nil {
		return
	}
	if status != 0 {
		return errors.New("Can't complete SOCKS5 connection.")
	}
	// skip reserved
	if _, err = reader.Discard(1); err != nil {
		return
	}
	if _, err = readSocks5Addr(reader); err != nil {
		return
	}
	return
}

func (c *Socks5Client) handleUDPAssociate(tcpConn net.Conn, targetAddr *socks5Addr) (net.Conn, error) {
	// Parse the SOCKS5 reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT
	reader := bufio.NewReader(tcpConn)
	version, err := reader.ReadByte()
	if err != nil {
		tcpConn.Close()
		return nil, err
	}
	if version != socks5version {
		tcpConn.Close()
		return nil, errVersionError
	}
	status, err := reader.ReadByte()
	if err != nil {
		tcpConn.Close()
		return nil, err
	}
	if status != 0 {
		tcpConn.Close()
		return nil, errors.New("SOCKS5 UDP ASSOCIATE failed")
	}
	// skip RSV
	if _, err = reader.Discard(1); err != nil {
		tcpConn.Close()
		return nil, err
	}
	// read BND.ADDR + BND.PORT (the relay address)
	relayAddr, err := readSocks5Addr(reader)
	if err != nil {
		tcpConn.Close()
		return nil, err
	}

	// If the relay returned 0.0.0.0 or [::], use the proxy server's IP instead.
	relayIP := net.IP(relayAddr.addr)
	if relayIP.IsUnspecified() {
		proxyHost, _, _ := net.SplitHostPort(c.proxy.Host)
		if ip := net.ParseIP(proxyHost); ip != nil {
			relayAddr.addr = ip
			if isIPv4(ip) {
				relayAddr.addrType = socks5AddressTypeIPv4
				relayAddr.addr = ip.To4()
			} else {
				relayAddr.addrType = socks5AddressTypeIPv6
			}
		}
	}

	// Resolve the relay address and open a local UDP socket connected to it.
	relayUDPAddr, err := net.ResolveUDPAddr("udp", relayAddr.Address())
	if err != nil {
		tcpConn.Close()
		return nil, err
	}
	udpConn, err := net.DialUDP("udp", nil, relayUDPAddr)
	if err != nil {
		tcpConn.Close()
		return nil, err
	}

	return newSocks5UDPConn(udpConn, tcpConn, targetAddr), nil
}

func (c *Socks5Client) isTLS() bool {
	return strings.ToUpper(c.proxy.Scheme) == "SOCKS5+TLS"
}
