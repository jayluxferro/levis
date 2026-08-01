// Package transport provides UDP multicast and TCP unicast transports
// for Levis packets (SPEC-levis-unification.md §1.9).
package transport

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/jayluxferro/levis/v2"
)

// udpListenConfig enables SO_REUSEADDR (mirroring the canonical
// Python reference) and SO_REUSEPORT before bind, so multiple Levis
// nodes can share the same UDP port on one host — a requirement for
// multicast operation. SO_REUSEPORT is needed on macOS/BSD where
// SO_REUSEADDR alone rejects duplicate UDP binds.
var udpListenConfig = net.ListenConfig{
	Control: func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
		})
		if err != nil {
			return err
		}
		return sockErr
	},
}

const (
	defaultUDPPort   = 5353
	defaultBindAddr  = "0.0.0.0"
	maxDatagramBytes = 65535
)

// UdpTransportConfig configures a UdpTransport. Zero values fall
// back to the canonical defaults: multicast address "224.0.0.1",
// port 5353, bind address "0.0.0.0". An empty MulticastAddress
// disables group membership and yields a plain unicast socket
// (useful for single-host loopback tests).
type UdpTransportConfig struct {
	MulticastAddress string
	Port             int
	BindAddress      string
}

// PacketHandler receives a decoded packet and the sender address.
type PacketHandler func(pkt *v2.LevisPacket, addr *net.UDPAddr)

// UdpTransport is a UDP multicast transport for Levis discovery and
// broadcast. Bind creates the socket with SO_REUSEADDR, binds it to
// the configured address and port, and joins the multicast group
// with IP_ADD_MEMBERSHIP (mirroring the canonical Python reference).
// Send transmits to the group; RecvOnce decodes one datagram and
// dispatches it to registered handlers.
type UdpTransport struct {
	config   UdpTransportConfig
	group    [4]byte
	joined   bool
	sock     *net.UDPConn
	handlers []PacketHandler
	mu       sync.RWMutex
}

// NewUdpTransport creates a UdpTransport with the given config,
// applying defaults to zero-valued fields.
func NewUdpTransport(cfg UdpTransportConfig) *UdpTransport {
	if cfg.Port == 0 {
		cfg.Port = defaultUDPPort
	}
	if cfg.BindAddress == "" {
		cfg.BindAddress = defaultBindAddr
	}
	return &UdpTransport{config: cfg}
}

// setMembership adds or drops IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP
// for the multicast group on the socket. The membership interface is
// the bind address (mirroring the Python reference's use of
// inet_aton(bind_address) in the mreq), which selects lo0 for
// single-host loopback operation and the default interface for a
// wildcard bind.
func (t *UdpTransport) setMembership(conn *net.UDPConn, add bool) error {
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	iface := [4]byte{}
	ip4 := net.ParseIP(t.config.BindAddress).To4()
	if ip4 != nil {
		copy(iface[:], ip4)
	}
	var sockErr error
	err = rc.Control(func(fd uintptr) {
		mreq := &syscall.IPMreq{Multiaddr: t.group, Interface: iface}
		if add {
			sockErr = syscall.SetsockoptIPMreq(int(fd), syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
		} else {
			sockErr = syscall.SetsockoptIPMreq(int(fd), syscall.IPPROTO_IP, syscall.IP_DROP_MEMBERSHIP, mreq)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// Bind creates the socket, binds it to the configured address and
// port, and joins the multicast group (unless MulticastAddress is
// empty). Bind is idempotent.
func (t *UdpTransport) Bind() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sock != nil {
		return nil
	}

	pc, err := udpListenConfig.ListenPacket(context.Background(), "udp4",
		net.JoinHostPort(t.config.BindAddress, strconv.Itoa(t.config.Port)))
	if err != nil {
		return err
	}
	conn := pc.(*net.UDPConn)

	if group := net.ParseIP(t.config.MulticastAddress); group != nil && group.IsMulticast() {
		ip4 := group.To4()
		if ip4 == nil {
			conn.Close()
			return errors.New("udp transport: multicast address is not IPv4")
		}
		copy(t.group[:], ip4)
		if err := t.setMembership(conn, true); err != nil {
			conn.Close()
			return err
		}
		// Route outgoing multicast through the bind interface so
		// single-host loopback operation (bind 127.0.0.1) works on
		// macOS, where the kernel would otherwise choose the default
		// non-loopback interface.
		if iface := net.ParseIP(t.config.BindAddress).To4(); iface != nil {
			_ = setMulticastInterface(conn, iface)
		}
		t.joined = true
	}
	t.sock = conn
	return nil
}

// setMulticastInterface sets IP_MULTICAST_IF on the socket.
func setMulticastInterface(conn *net.UDPConn, iface []byte) error {
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = rc.Control(func(fd uintptr) {
		var addr [4]byte
		copy(addr[:], iface)
		sockErr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, addr)
	})
	if err != nil {
		return err
	}
	return sockErr
}

// Close leaves the multicast group (if joined) and closes the socket.
func (t *UdpTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sock == nil {
		return nil
	}
	if t.joined {
		_ = t.setMembership(t.sock, false)
	}
	err := t.sock.Close()
	t.sock = nil
	return err
}

// Send encodes and sends a Levis packet to the multicast group (or to
// loopback when running in unicast mode).
func (t *UdpTransport) Send(pkt *v2.LevisPacket) error {
	t.mu.RLock()
	sock := t.sock
	t.mu.RUnlock()
	if sock == nil {
		return errors.New("udp transport not bound")
	}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		return err
	}

	var dst *net.UDPAddr
	if t.joined {
		dst = &net.UDPAddr{IP: net.IPv4(t.group[0], t.group[1], t.group[2], t.group[3]), Port: t.config.Port}
	} else {
		dst = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: t.config.Port}
	}
	_, err = sock.WriteTo(wire, dst)
	return err
}

// OnPacket registers a handler for received packets. Handlers are
// invoked by RecvOnce with the decoded packet and sender address.
func (t *UdpTransport) OnPacket(handler PacketHandler) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.handlers = append(t.handlers, handler)
}

// RecvOnce blocks up to timeout for one datagram, decodes it, and
// dispatches it to all registered handlers. It returns true when a
// packet was received and false when the deadline elapsed without
// one.
func (t *UdpTransport) RecvOnce(timeout time.Duration) (bool, error) {
	t.mu.RLock()
	sock := t.sock
	t.mu.RUnlock()
	if sock == nil {
		return false, errors.New("udp transport not bound")
	}
	if err := sock.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return false, err
	}

	buf := make([]byte, maxDatagramBytes)
	n, addr, err := sock.ReadFromUDP(buf)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return false, nil
		}
		return false, err
	}

	pkt, err := v2.ParsePacket(buf[:n])
	if err != nil {
		return false, err
	}

	t.mu.RLock()
	handlers := append([]PacketHandler(nil), t.handlers...)
	t.mu.RUnlock()
	for _, handler := range handlers {
		handler(pkt, addr)
	}
	return true, nil
}
