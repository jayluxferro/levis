package udplevis

import (
  "net"
	"github.com/jayluxferro/levis/v1"
)

// Conn is a Levis client connection.
type Conn struct {
  conn *net.UDPConn
  buf []byte
}

// Connects a Levis client over UDP.
func Dial(n, addr string) (*Conn, error) {
  uaddr, err := net.ResolveUDPAddr(n, addr)
  if err != nil {
    return nil, err
  }

  s, err := net.DialUDP("udp", nil, uaddr)
  if err != nil {
    return nil, err
  }

  return &Conn{s, make([]byte, v1.MaxPktLen)}, nil
}

// send a message and receive a response if any.
func (c *Conn) Send(req v1.Message) (*v1.Message, error){
  err := Transmit(c.conn, nil, req)
  if err != nil {
    return nil, err
  }

  if !req.IsConfirmable(){
    return nil, nil
  }

  rv, err := Receive(c.conn, c.buf)
  if err != nil {
    return nil, err
  }

  return &rv, nil
}
