package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/jayluxferro/levis/v2"
)

// maxFrameSize bounds a single length-prefixed TCP frame at 16 MiB —
// the 4-byte length prefix allows up to ~4 GiB, but sane Levis
// packets are far smaller.
const maxFrameSize = 1 << 24

// recvExact reads exactly size bytes from r.
func recvExact(r io.Reader, size int) ([]byte, error) {
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// readFrame reads one 4-byte length-prefixed frame from r.
func readFrame(r io.Reader) ([]byte, error) {
	lenBuf, err := recvExact(r, 4)
	if err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(lenBuf)
	if size > maxFrameSize {
		return nil, fmt.Errorf("tcp frame too large: %d bytes", size)
	}
	return recvExact(r, int(size))
}

// writeFrame writes wire bytes as a 4-byte big-endian length-prefixed
// frame.
func writeFrame(w io.Writer, wire []byte) error {
	frame := make([]byte, 4+len(wire))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(wire)))
	copy(frame[4:], wire)
	_, err := w.Write(frame)
	return err
}

// TcpTransport is a TCP unicast client for point-to-point Levis
// request/response. Frames are 4-byte big-endian length-prefixed and
// TCP_NODELAY is enabled.
type TcpTransport struct {
	conn net.Conn
}

// Connect dials a TCP server at host:port.
func (t *TcpTransport) Connect(host string, port int) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), 5*time.Second)
	if err != nil {
		return err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	t.conn = conn
	return nil
}

// Send sends a Levis packet and blocks for the response frame,
// returning the decoded response packet.
func (t *TcpTransport) Send(pkt *v2.LevisPacket) (*v2.LevisPacket, error) {
	if t.conn == nil {
		return nil, errors.New("tcp transport not connected")
	}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := writeFrame(t.conn, wire); err != nil {
		return nil, err
	}
	respWire, err := readFrame(t.conn)
	if err != nil {
		return nil, err
	}
	return v2.ParsePacket(respWire)
}

// Close closes the underlying connection.
func (t *TcpTransport) Close() error {
	if t.conn == nil {
		return nil
	}
	err := t.conn.Close()
	t.conn = nil
	return err
}

// TcpServerHandler processes an incoming packet and returns the
// response to write back, or nil for no response.
type TcpServerHandler func(pkt *v2.LevisPacket) (*v2.LevisPacket, error)

// TcpServer accepts TCP connections and dispatches length-prefixed
// Levis frames to a handler, writing back any response the handler
// returns.
type TcpServer struct {
	handler  TcpServerHandler
	listener net.Listener
	conns    map[net.Conn]struct{}
	mu       sync.Mutex
	done     chan struct{}
	wg       sync.WaitGroup
}

// NewTcpServer creates a server with the given packet handler.
func NewTcpServer(handler TcpServerHandler) *TcpServer {
	if handler == nil {
		handler = func(*v2.LevisPacket) (*v2.LevisPacket, error) { return nil, nil }
	}
	return &TcpServer{
		handler: handler,
		conns:   make(map[net.Conn]struct{}),
		done:    make(chan struct{}),
	}
}

// Listen starts accepting connections on host:port. Pass port 0 to
// let the kernel choose (see Addr).
func (s *TcpServer) Listen(port int, host string) error {
	if host == "" {
		host = "0.0.0.0"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return err
	}
	s.listener = ln
	go s.acceptLoop()
	return nil
}

// Addr returns the listener address, or nil before Listen.
func (s *TcpServer) Addr() net.Addr {
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *TcpServer) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go s.handleConn(conn)
	}
}

func (s *TcpServer) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	for {
		wire, err := readFrame(conn)
		if err != nil {
			return
		}
		pkt, err := v2.ParsePacket(wire)
		if err != nil {
			return
		}
		resp, err := s.handler(pkt)
		if err != nil {
			return
		}
		if resp == nil {
			continue
		}
		respWire, err := resp.MarshalBinary()
		if err != nil {
			return
		}
		if err := writeFrame(conn, respWire); err != nil {
			return
		}
	}
}

// Close stops the listener and closes all accepted connections.
func (s *TcpServer) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	var err error
	if s.listener != nil {
		err = s.listener.Close()
	}
	s.mu.Lock()
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}
