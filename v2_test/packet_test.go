package v2_test

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/jayluxferro/levis/v2"
)

func mustPacket(t *testing.T, pkt *v2.LevisPacket) *v2.LevisPacket {
	t.Helper()
	return pkt
}

func TestFixedHeaderSize(t *testing.T) {
	if v2.FixedHeaderSize != 39 {
		t.Fatalf("FixedHeaderSize = %d, want 39", v2.FixedHeaderSize)
	}
}

func TestMarshalParseRoundTrip(t *testing.T) {
	types := []struct {
		name string
		typ  v2.LevisType
	}{
		{"discovery_request", v2.DiscoveryRequest},
		{"discovery_response", v2.DiscoveryResponse},
		{"request", v2.Request},
		{"response", v2.Response},
		{"acknowledgment", v2.Acknowledgment},
	}

	for _, tc := range types {
		t.Run(tc.name, func(t *testing.T) {
			original := &v2.LevisPacket{
				NdnPayloadHash: v2.ContentHash("ndn/local/sensor"),
				MsgType:        tc.typ,
				SeqNum:         7,
				SeqLen:         1,
				OptionalData:   []byte(`{"probe":true}`),
			}

			wire, err := original.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if len(wire) != v2.FixedHeaderSize+len(original.OptionalData) {
				t.Fatalf("wire length = %d, want %d", len(wire), v2.FixedHeaderSize+len(original.OptionalData))
			}

			parsed, err := v2.ParsePacket(wire)
			if err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
			if parsed.NdnPayloadHash != original.NdnPayloadHash {
				t.Errorf("hash mismatch: %x != %x", parsed.NdnPayloadHash, original.NdnPayloadHash)
			}
			if parsed.MsgType != original.MsgType {
				t.Errorf("MsgType mismatch: %d != %d", parsed.MsgType, original.MsgType)
			}
			if parsed.SeqNum != original.SeqNum {
				t.Errorf("SeqNum mismatch: %d != %d", parsed.SeqNum, original.SeqNum)
			}
			if parsed.SeqLen != original.SeqLen {
				t.Errorf("SeqLen mismatch: %d != %d", parsed.SeqLen, original.SeqLen)
			}
			if parsed.Checksum != original.Checksum {
				t.Errorf("Checksum mismatch: 0x%04x != 0x%04x", parsed.Checksum, original.Checksum)
			}
			if !bytes.Equal(parsed.OptionalData, original.OptionalData) {
				t.Errorf("OptionalData mismatch: %q != %q", parsed.OptionalData, original.OptionalData)
			}
		})
	}
}

func TestMarshalSetsChecksum(t *testing.T) {
	pkt := &v2.LevisPacket{
		NdnPayloadHash: v2.ContentHash("ndn/local/sensor"),
		MsgType:        v2.Request,
		SeqNum:         3,
		SeqLen:         1,
	}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	stored := binary.BigEndian.Uint16(wire[37:39])
	if stored != pkt.Checksum {
		t.Errorf("wire checksum 0x%04x != packet checksum 0x%04x", stored, pkt.Checksum)
	}
	if stored == 0 {
		t.Error("expected a non-zero checksum")
	}
}

func TestWireHeaderLayout(t *testing.T) {
	hash := v2.ContentHash("ndn/local/sensor")
	pkt := &v2.LevisPacket{
		NdnPayloadHash: hash,
		MsgType:        v2.Response,
		SeqNum:         0x01020304,
		SeqLen:         0x0A0B0C0D,
		OptionalData:   []byte(`{"data":"x"}`),
	}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	// Bytes 0-27: ndnPayloadHash
	if !bytes.Equal(wire[0:28], hash[:]) {
		t.Error("bytes 0-27 do not carry ndnPayloadHash")
	}
	// Byte 28: msgType
	if wire[28] != byte(v2.Response) {
		t.Errorf("byte 28 = 0x%02x, want 0x%02x", wire[28], byte(v2.Response))
	}
	// Bytes 29-32: seqNum big-endian
	if got := binary.BigEndian.Uint32(wire[29:33]); got != 0x01020304 {
		t.Errorf("seqNum = 0x%08x, want 0x01020304", got)
	}
	// Bytes 33-36: seqLen big-endian
	if got := binary.BigEndian.Uint32(wire[33:37]); got != 0x0A0B0C0D {
		t.Errorf("seqLen = 0x%08x, want 0x0A0B0C0D", got)
	}
	// Bytes 37-38: checksum = internet checksum over bytes 0-36
	want := v2.InternetChecksum16(wire[:37])
	if got := binary.BigEndian.Uint16(wire[37:39]); got != want {
		t.Errorf("checksum = 0x%04x, want 0x%04x", got, want)
	}
	// Bytes 39+: optionalData
	if !bytes.Equal(wire[39:], pkt.OptionalData) {
		t.Error("bytes 39+ do not carry optionalData")
	}
}

func TestParseRejectsShortPacket(t *testing.T) {
	for _, size := range []int{0, 1, 38} {
		if _, err := v2.ParsePacket(make([]byte, size)); err == nil {
			t.Errorf("ParsePacket(%d bytes) succeeded, want error", size)
		} else if !strings.Contains(err.Error(), "shorter") {
			t.Errorf("ParsePacket(%d bytes) error = %q, want 'shorter'", size, err)
		}
	}
}

func TestParseRejectsTamperedHeader(t *testing.T) {
	pkt := mustPacket(t, v2.BuildRequest("ndn/local/sensor", 3, "telemetry/latest", v2.FixtureFlowID(3, "")))
	wire, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	// Tamper a header byte (seqNum field) without fixing the checksum.
	tampered := append([]byte(nil), wire...)
	tampered[30] ^= 0xFF
	if _, err := v2.ParsePacket(tampered); err == nil {
		t.Fatal("ParsePacket accepted a tampered header")
	} else if !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("error = %q, want 'checksum mismatch'", err)
	}
}

func TestParseRejectsUnsupportedMsgType(t *testing.T) {
	hash := v2.ContentHash("ndn/local/sensor")
	header := make([]byte, v2.FixedHeaderSize)
	copy(header[0:28], hash[:])
	header[28] = 0x05 // reserved wire type
	binary.BigEndian.PutUint32(header[29:33], 1)
	binary.BigEndian.PutUint32(header[33:37], 1)
	binary.BigEndian.PutUint16(header[37:39], v2.InternetChecksum16(header[:37]))

	if _, err := v2.ParsePacket(header); err == nil {
		t.Fatal("ParsePacket accepted an unsupported message type")
	} else if !strings.Contains(err.Error(), "unsupported message type") {
		t.Errorf("error = %q, want 'unsupported message type'", err)
	}
}

func TestMarshalRejectsOversizedMsgType(t *testing.T) {
	pkt := &v2.LevisPacket{
		NdnPayloadHash: v2.ContentHash("ndn/local/sensor"),
		MsgType:        v2.LevisType(8), // does not fit the 3-bit wire field
		SeqNum:         1,
		SeqLen:         1,
	}
	if _, err := pkt.MarshalBinary(); err == nil {
		t.Fatal("MarshalBinary accepted MsgType 8")
	}
}

func TestParsePreservesLowThreeBitsOnly(t *testing.T) {
	// The canonical wire format only uses the lower 3 bits of the
	// msgType byte; parsing masks the rest.
	hash := v2.ContentHash("ndn/local/sensor")
	header := make([]byte, v2.FixedHeaderSize)
	copy(header[0:28], hash[:])
	header[28] = byte(v2.Request) | 0xF0 // high bits set
	binary.BigEndian.PutUint32(header[29:33], 1)
	binary.BigEndian.PutUint32(header[33:37], 1)
	binary.BigEndian.PutUint16(header[37:39], v2.InternetChecksum16(header[:37]))

	pkt, err := v2.ParsePacket(header)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if pkt.MsgType != v2.Request {
		t.Errorf("MsgType = %d, want Request (2)", pkt.MsgType)
	}
}

func TestInternetChecksum16Vectors(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want uint16
	}{
		// Empty input: complement of zero.
		{"empty", nil, 0xFFFF},
		// All-zero data: complement of zero.
		{"zeros", make([]byte, 10), 0xFFFF},
		// Single 16-bit word 0x0001.
		{"one", []byte{0x00, 0x01}, 0xFFFE},
		// RFC 1071 / classic IPv4 header example with the checksum
		// field zeroed: computes to 0xB861.
		{"rfc1071_ipv4", []byte{
			0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
			0x40, 0x11, 0x00, 0x00, 0xC0, 0xA8, 0x00, 0x01,
			0xC0, 0xA8, 0x00, 0xC7,
		}, 0xB861},
		// Odd-length input pads the trailing byte with a zero low byte.
		{"odd_length", []byte{0x00, 0x01, 0x02}, 0xFDFE}, // 0x0001 + 0x0200 = 0x0201 -> ~0x0201 = 0xFDFE
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := v2.InternetChecksum16(tc.data); got != tc.want {
				t.Errorf("InternetChecksum16 = 0x%04x, want 0x%04x", got, tc.want)
			}
		})
	}
}

func TestContentHashStableAnd28Bytes(t *testing.T) {
	h1 := v2.ContentHash("sensor/temperature")
	h2 := v2.ContentHash("sensor/temperature")
	h3 := v2.ContentHash("sensor/humidity")
	if len(h1) != 28 {
		t.Errorf("hash length = %d, want 28", len(h1))
	}
	if h1 != h2 {
		t.Error("ContentHash is not deterministic")
	}
	if h1 == h3 {
		t.Error("distinct names must hash distinctly")
	}
}
