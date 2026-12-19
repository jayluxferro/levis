package v2_test

import (
	"context"
	"testing"
	"time"

	v2 "github.com/jayluxferro/levis/v2"
	"github.com/jayluxferro/levis/v2/transport"
)

func TestNativeDTLSPSKRoundTrip(t *testing.T) {
	cfg := transport.DTLSConfig{
		PSK:              []byte("levis-native-dtls-psk-secret-32b"),
		PSKIdentityHint:  "levis-test-node",
		HandshakeTimeout: 3 * time.Second,
	}

	ln, err := transport.ListenDTLS("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("ListenDTLS: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srvErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		defer conn.Close()
		pkt, _, err := conn.RecvPacket()
		if err != nil {
			srvErr <- err
			return
		}
		resp := v2.BuildResponse("ndn/local/sensor/temperature", pkt.SeqNum, "24.1C", "flow-dtls-1")
		_, err = conn.SendPacket(resp)
		srvErr <- err
	}()

	cli, err := transport.DialDTLS(ctx, ln.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("DialDTLS: %v", err)
	}
	defer cli.Close()

	req := v2.BuildRequest("ndn/local/sensor/temperature", 7, "ndn/local/sensor/temperature", "flow-dtls-1")
	if _, err := cli.SendPacket(req); err != nil {
		t.Fatalf("SendPacket: %v", err)
	}
	resp, _, err := cli.RecvPacket()
	if err != nil {
		t.Fatalf("RecvPacket: %v", err)
	}
	if resp.MsgType != v2.Response || resp.SeqNum != 7 {
		t.Fatalf("unexpected response: type=%v seq=%d", resp.MsgType, resp.SeqNum)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
