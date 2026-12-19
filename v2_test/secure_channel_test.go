package v2_test

import (
	"bytes"
	"testing"

	v2 "github.com/jayluxferro/levis/v2"
)

func TestBinarySecureChannelRoundTripAndOverhead(t *testing.T) {
	tx, err := v2.NewBinarySecureChannel([]byte("test-secret"), "lan-a", []byte{0x11, 0x22, 0x33, 0x44})
	if err != nil {
		t.Fatalf("NewBinarySecureChannel: %v", err)
	}
	rx, err := v2.NewBinarySecureChannel([]byte("test-secret"), "lan-a", nil)
	if err != nil {
		t.Fatalf("NewBinarySecureChannel rx: %v", err)
	}

	pkt := v2.BuildRequest("ndn/local/sensor/temperature", 7, "ndn/local/sensor/temperature", "flow-7")
	plain, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	wire, err := tx.Encode(pkt)
	if err != nil {
		t.Fatalf("tx.Encode: %v", err)
	}
	if len(wire) != len(plain)+v2.AEADOverheadBytes {
		t.Fatalf("wire len = %d, want %d", len(wire), len(plain)+v2.AEADOverheadBytes)
	}
	if bytes.Contains(wire, []byte("temperature")) {
		t.Fatalf("plaintext leaked into encrypted AEAD wire")
	}

	decoded, err := rx.Decode(wire)
	if err != nil {
		t.Fatalf("rx.Decode: %v", err)
	}
	reenc, _ := decoded.MarshalBinary()
	if !bytes.Equal(reenc, plain) {
		t.Fatalf("decoded packet mismatch")
	}
}

func TestBinarySecureChannelTamperAndReplayWindow(t *testing.T) {
	salt := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	tx, _ := v2.NewBinarySecureChannel([]byte("secret-a"), "lan-a", salt)
	rx, _ := v2.NewBinarySecureChannel([]byte("secret-a"), "lan-a", nil)
	otherCh, _ := v2.NewBinarySecureChannel([]byte("secret-a"), "lan-b", nil)
	pkt := v2.BuildRequest("ndn/test", 1, "ndn/test", "flow-1")

	w1, _ := tx.EncodeWithParams(pkt, 1, salt)
	w2, _ := tx.EncodeWithParams(pkt, 2, salt)
	w5, _ := tx.EncodeWithParams(pkt, 5, salt)
	w70, _ := tx.EncodeWithParams(pkt, 70, salt)

	if _, err := otherCh.Decode(w1); err == nil {
		t.Fatalf("expected channel_id mismatch error")
	}
	tampered := append([]byte(nil), w1...)
	tampered[25] ^= 0xff
	if _, err := rx.Decode(tampered); err == nil {
		t.Fatalf("expected AEAD auth error on tampered ciphertext")
	}

	// Out-of-order within window
	if _, err := rx.Decode(w5); err != nil {
		t.Fatalf("decode w5: %v", err)
	}
	if _, err := rx.Decode(w2); err != nil {
		t.Fatalf("decode w2: %v", err)
	}
	if _, err := rx.Decode(w1); err != nil {
		t.Fatalf("decode w1: %v", err)
	}
	// Duplicate rejected
	if _, err := rx.Decode(w2); err == nil {
		t.Fatalf("expected duplicate replay rejection")
	}
	// Delayed replay outside 64-packet window rejected
	if _, err := rx.Decode(w70); err != nil {
		t.Fatalf("decode w70: %v", err)
	}
	if _, err := rx.Decode(w1); err == nil {
		t.Fatalf("expected out-of-window delayed replay rejection")
	}
	// Forged high counter does not pollute window
	forged, _ := tx.EncodeWithParams(pkt, 999, salt)
	forged[len(forged)-1] ^= 0x01
	if _, err := rx.Decode(forged); err == nil {
		t.Fatalf("expected forged tag rejection")
	}
	w69, _ := tx.EncodeWithParams(pkt, 69, salt)
	if _, err := rx.Decode(w69); err != nil {
		t.Fatalf("expected w69 to remain valid inside window: %v", err)
	}
}
