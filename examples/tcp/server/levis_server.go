package main

import (
	"github.com/jayluxferro/levis/v1"
	"log"
	"net"
	"github.com/jayluxferro/levis/tcp"
	"os"
)

func handleA(l *net.TCPConn, a *net.TCPAddr, m *v1.Message) *v1.Message {
	log.Printf("Got message in handleA: %#v from %v", m, l.RemoteAddr().String())
	if m.IsConfirmable() {
		res := &v1.Message{
			Type:						v1.Acknowledgement,
			Code:						v1.POST,
			ContentFormat:	m.ContentFormat,
			MessageID:			m.MessageID,
			Payload:				m.Payload,
		}
		log.Printf("Transmitting from A %#v", res)
		return res
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(1)
	}

	mux := tcplevis.NewServeMux()
	mux.Handle(tcplevis.FuncHandler(handleA))

	log.Fatal(tcplevis.ListenAndServe("tcp", os.Args[1], mux))
}
