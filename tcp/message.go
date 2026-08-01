package tcplevis

import (
	"github.com/jayluxferro/levis/v1"
	"net"
	"time"
)

// Transmit a message
func Transmit(l *net.TCPConn, a *net.TCPAddr, m v1.Message) error {
	d, err := m.MarshalBinary()
	if err != nil {
		return err
	}

	_, err = l.Write(d)
	return err
}

// Receive a message
func Receive(l *net.TCPConn, buf []byte) (v1.Message, error) {
	l.SetReadDeadline(time.Now().Add(v1.ResponseTimeout))

	_, err := l.Read(buf)
	if err != nil {
		return v1.Message{}, err
	}

	return v1.ParseMessage(buf)
}
