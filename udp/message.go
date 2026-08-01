package udplevis

import (
  "net"
  "time"
	"github.com/jayluxferro/levis/v1"
)

// Transmit a message
func Transmit(l *net.UDPConn, a *net.UDPAddr, m v1.Message) error {
  d, err := m.MarshalBinary()
  if err != nil {
    return err
  }

  if a == nil {
    _, err = l.Write(d)
  } else {
    _, err = l.WriteTo(d, a)
  }

  return err
}

// Receive a message
func Receive(l *net.UDPConn, buf []byte) (v1.Message, error) {
  l.SetReadDeadline(time.Now().Add(v1.ResponseTimeout)) 

  nr, _, err := l.ReadFromUDP(buf)
  if err != nil {
    return v1.Message{}, err
  }

  return v1.ParseMessage(buf[:nr])
}
