package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/pion/dtls/v3"
	v2 "github.com/jayluxferro/levis/v2"
)

// DTLSConfig configures a native Pion DTLS 1.2 PSK UDP transport for Levis v2.
type DTLSConfig struct {
	PSK              []byte
	PSKIdentityHint  string
	CipherSuites     []dtls.CipherSuiteID
	HandshakeTimeout time.Duration
	MTU              int
}

func (c DTLSConfig) toPionConfig() (*dtls.Config, error) {
	if len(c.PSK) == 0 {
		return nil, errors.New("levis dtls: PSK must not be empty")
	}
	suites := c.CipherSuites
	if len(suites) == 0 {
		suites = []dtls.CipherSuiteID{
			dtls.TLS_PSK_WITH_AES_128_GCM_SHA256,
			dtls.TLS_PSK_WITH_AES_128_CCM_8,
		}
	}
	mtu := c.MTU
	if mtu <= 0 {
		mtu = 1200
	}
	hint := c.PSKIdentityHint
	if hint == "" {
		hint = "levis-iot-peer"
	}
	pskCopy := append([]byte(nil), c.PSK...)
	return &dtls.Config{
		PSK: func(hint []byte) ([]byte, error) {
			return pskCopy, nil
		},
		PSKIdentityHint:      []byte(hint),
		CipherSuites:         suites,
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		MTU:                  mtu,
	}, nil
}

// DTLSConn wraps an established native DTLS connection carrying Levis packets.
type DTLSConn struct {
	conn *dtls.Conn
}

// DialDTLS performs a real cryptographic DTLS PSK handshake over UDP to addr.
func DialDTLS(ctx context.Context, addr string, cfg DTLSConfig) (*DTLSConn, error) {
	pcfg, err := cfg.toPionConfig()
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("levis dtls resolve %s: %w", addr, err)
	}
	conn, err := dtls.Dial("udp", udpAddr, pcfg)
	if err != nil {
		return nil, fmt.Errorf("levis dtls dial %s: %w", addr, err)
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("levis dtls handshake: %w", err)
	}
	return &DTLSConn{conn: conn}, nil
}

// SendPacket encodes pkt into canonical Levis wire bytes and transmits it over DTLS.
func (c *DTLSConn) SendPacket(pkt *v2.LevisPacket) (int, error) {
	raw, err := pkt.MarshalBinary()
	if err != nil {
		return 0, err
	}
	n, err := c.conn.Write(raw)
	return n, err
}

// RecvPacket reads one encrypted DTLS record and parses it as a LevisPacket.
func (c *DTLSConn) RecvPacket() (*v2.LevisPacket, int, error) {
	buf := make([]byte, 16384)
	n, err := c.conn.Read(buf)
	if err != nil {
		return nil, 0, err
	}
	pkt, err := v2.ParsePacket(buf[:n])
	if err != nil {
		return nil, n, err
	}
	return pkt, n, nil
}

// Close closes the underlying DTLS session cleanly.
func (c *DTLSConn) Close() error {
	return c.conn.Close()
}

// DTLSListener accepts native DTLS PSK connections over UDP.
type DTLSListener struct {
	listener net.Listener
	timeout  time.Duration
}

// ListenDTLS binds a native DTLS PSK UDP listener on addr.
func ListenDTLS(addr string, cfg DTLSConfig) (*DTLSListener, error) {
	pcfg, err := cfg.toPionConfig()
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("levis dtls resolve %s: %w", addr, err)
	}
	ln, err := dtls.Listen("udp", udpAddr, pcfg)
	if err != nil {
		return nil, fmt.Errorf("levis dtls listen %s: %w", addr, err)
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &DTLSListener{listener: ln, timeout: timeout}, nil
}

// Addr returns the bound UDP listener address.
func (l *DTLSListener) Addr() net.Addr {
	return l.listener.Addr()
}

// Accept waits for a peer, completes the DTLS PSK handshake, and returns a DTLSConn.
func (l *DTLSListener) Accept(ctx context.Context) (*DTLSConn, error) {
	rawConn, err := l.listener.Accept()
	if err != nil {
		return nil, err
	}
	dconn, ok := rawConn.(*dtls.Conn)
	if !ok {
		_ = rawConn.Close()
		return nil, errors.New("levis dtls: unexpected connection type")
	}
	hctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	if err := dconn.HandshakeContext(hctx); err != nil {
		_ = dconn.Close()
		return nil, fmt.Errorf("levis dtls server handshake: %w", err)
	}
	return &DTLSConn{conn: dconn}, nil
}

// Close stops the DTLS listener.
func (l *DTLSListener) Close() error {
	return l.listener.Close()
}
