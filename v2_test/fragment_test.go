package v2_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jayluxferro/levis/v2"
)

func bigPayload(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	for i := 0; i < 5000; i++ {
		sb.WriteByte(byte('a' + i%26))
	}
	return sb.String()
}

func TestFragmentReassembleRoundTrip(t *testing.T) {
	flowID := v2.FixtureFlowID(41, "")
	original := v2.BuildRequest(testContentName, 41, bigPayload(t), flowID)

	fragments, err := v2.FragmentPacket(original, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}
	// Payload JSON is ~5020 bytes; chunks are 1200-39 = 1161 bytes.
	if len(fragments) != 5 {
		t.Errorf("fragment count = %d, want 5", len(fragments))
	}

	reassembled, err := v2.ReassembleFragments(fragments)
	if err != nil {
		t.Fatalf("ReassembleFragments: %v", err)
	}

	if reassembled.NdnPayloadHash != original.NdnPayloadHash {
		t.Errorf("reassembled hash mismatch")
	}
	if reassembled.MsgType != original.MsgType {
		t.Errorf("reassembled MsgType = %d, want %d", reassembled.MsgType, original.MsgType)
	}
	if !bytes.Equal(reassembled.OptionalData, original.OptionalData) {
		t.Errorf("reassembled OptionalData mismatch (len %d vs %d)", len(reassembled.OptionalData), len(original.OptionalData))
	}
	if reassembled.SeqNum != 0 {
		t.Errorf("reassembled SeqNum = %d, want 0 (canonical reassembly)", reassembled.SeqNum)
	}
	if reassembled.SeqLen != uint32(len(fragments)) {
		t.Errorf("reassembled SeqLen = %d, want %d", reassembled.SeqLen, len(fragments))
	}
	// The reassembled packet is itself valid on the wire.
	if _, err := reassembled.MarshalBinary(); err != nil {
		t.Errorf("reassembled packet does not marshal: %v", err)
	}
}

func TestSingleFragment(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, "small", v2.FixtureFlowID(1, ""))
	fragments, err := v2.FragmentPacket(pkt, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}
	if len(fragments) != 1 {
		t.Fatalf("fragment count = %d, want 1", len(fragments))
	}
	parsed, err := v2.ParsePacket(fragments[0])
	if err != nil {
		t.Fatalf("ParsePacket(fragment): %v", err)
	}
	if parsed.SeqNum != 0 || parsed.SeqLen != 1 {
		t.Errorf("fragment header seq = %d/%d, want 0/1", parsed.SeqNum, parsed.SeqLen)
	}

	reassembled, err := v2.ReassembleFragments(fragments)
	if err != nil {
		t.Fatalf("ReassembleFragments: %v", err)
	}
	if !bytes.Equal(reassembled.OptionalData, pkt.OptionalData) {
		t.Error("reassembled payload mismatch")
	}
}

func TestFragmentHeaderSequence(t *testing.T) {
	pkt := v2.BuildResponse(testContentName, 7, bigPayload(t), v2.FixtureFlowID(7, ""))
	fragments, err := v2.FragmentPacket(pkt, 300)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}
	if len(fragments) < 2 {
		t.Fatalf("expected multiple fragments with MTU 300, got %d", len(fragments))
	}
	firstHash := pkt.NdnPayloadHash
	for i, raw := range fragments {
		parsed, err := v2.ParsePacket(raw)
		if err != nil {
			t.Fatalf("fragment %d does not parse: %v", i, err)
		}
		if parsed.SeqNum != uint32(i) {
			t.Errorf("fragment %d SeqNum = %d", i, parsed.SeqNum)
		}
		if parsed.SeqLen != uint32(len(fragments)) {
			t.Errorf("fragment %d SeqLen = %d, want %d", i, parsed.SeqLen, len(fragments))
		}
		if parsed.NdnPayloadHash != firstHash {
			t.Errorf("fragment %d hash mismatch", i)
		}
		if parsed.MsgType != pkt.MsgType {
			t.Errorf("fragment %d MsgType = %d, want %d", i, parsed.MsgType, pkt.MsgType)
		}
		// Every fragment must be a valid standalone packet.
		if len(raw) != v2.FixedHeaderSize+len(parsed.OptionalData) {
			t.Errorf("fragment %d wire length %d != header + optionalData", i, len(raw))
		}
	}
}

func TestReassembleOutOfOrder(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, bigPayload(t), v2.FixtureFlowID(1, ""))
	fragments, err := v2.FragmentPacket(pkt, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}
	shuffled := make([][]byte, len(fragments))
	for i, raw := range fragments {
		shuffled[len(fragments)-1-i] = raw
	}
	reassembled, err := v2.ReassembleFragments(shuffled)
	if err != nil {
		t.Fatalf("ReassembleFragments(shuffled): %v", err)
	}
	if !bytes.Equal(reassembled.OptionalData, pkt.OptionalData) {
		t.Error("out-of-order reassembly produced the wrong payload")
	}
}

func TestReassembleRejectsNoFragments(t *testing.T) {
	if _, err := v2.ReassembleFragments(nil); err == nil {
		t.Fatal("ReassembleFragments(nil) succeeded")
	}
	if _, err := v2.ReassembleFragments([][]byte{}); err == nil {
		t.Fatal("ReassembleFragments(empty) succeeded")
	}
}

func TestReassembleRejectsGap(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, bigPayload(t), v2.FixtureFlowID(1, ""))
	fragments, err := v2.FragmentPacket(pkt, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}
	// Drop fragment 1 -> seq numbers 0,2,3,4 with a gap at index 1.
	dropped := append([][]byte(nil), fragments[:1]...)
	dropped = append(dropped, fragments[2:]...)
	if _, err := v2.ReassembleFragments(dropped); err == nil {
		t.Fatal("ReassembleFragments with a gap succeeded")
	} else if !strings.Contains(err.Error(), "fragment gap") {
		t.Errorf("error = %q, want fragment gap", err)
	}
}

func TestReassembleRejectsHashMismatch(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, bigPayload(t), v2.FixtureFlowID(1, ""))
	fragments, err := v2.FragmentPacket(pkt, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}

	// Tamper fragment 1's content hash, re-finalizing its checksum.
	corrupted, err := v2.ParsePacket(fragments[1])
	if err != nil {
		t.Fatalf("ParsePacket(fragment 1): %v", err)
	}
	corrupted.NdnPayloadHash = v2.ContentHash("ndn/local/other")
	wire, err := corrupted.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(corrupted): %v", err)
	}
	fragments[1] = wire

	if _, err := v2.ReassembleFragments(fragments); err == nil {
		t.Fatal("ReassembleFragments with a hash mismatch succeeded")
	} else if !strings.Contains(err.Error(), "ndnPayloadHash mismatch") {
		t.Errorf("error = %q, want ndnPayloadHash mismatch", err)
	}
}

func TestReassembleRejectsTypeMismatch(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, bigPayload(t), v2.FixtureFlowID(1, ""))
	fragments, err := v2.FragmentPacket(pkt, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}

	// Change fragment 2's message type to Response, re-finalizing its
	// checksum.
	corrupted, err := v2.ParsePacket(fragments[2])
	if err != nil {
		t.Fatalf("ParsePacket(fragment 2): %v", err)
	}
	corrupted.MsgType = v2.Response
	wire, err := corrupted.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(corrupted): %v", err)
	}
	fragments[2] = wire

	if _, err := v2.ReassembleFragments(fragments); err == nil {
		t.Fatal("ReassembleFragments with a type mismatch succeeded")
	} else if !strings.Contains(err.Error(), "msgType mismatch") {
		t.Errorf("error = %q, want msgType mismatch", err)
	}
}

func TestFragmentRejectsSmallMTU(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, "x", v2.FixtureFlowID(1, ""))
	for _, mtu := range []int{0, 38, 39} {
		if _, err := v2.FragmentPacket(pkt, mtu); err == nil {
			t.Errorf("FragmentPacket(mtu=%d) succeeded, want error", mtu)
		}
	}
}

func TestReassembleRejectsNonJSONPayload(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, "x", v2.FixtureFlowID(1, ""))
	fragments, err := v2.FragmentPacket(pkt, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}
	// Corrupt the optionalData bytes of the only fragment. The header
	// checksum covers only the first 37 bytes, so the fragment still
	// parses; reassembly then fails on the JSON payload.
	bad := append([]byte(nil), fragments[0][:v2.FixedHeaderSize]...)
	bad = append(bad, []byte("not json")...)
	if _, err := v2.ReassembleFragments([][]byte{bad}); err == nil {
		t.Fatal("ReassembleFragments with non-JSON payload succeeded")
	} else if !strings.Contains(err.Error(), "not valid JSON") {
		t.Errorf("error = %q, want JSON validation failure", err)
	}
}

func TestFragmentRejectsShortFragment(t *testing.T) {
	if _, err := v2.ReassembleFragments([][]byte{[]byte("short")}); err == nil {
		t.Fatal("ReassembleFragments with a short fragment succeeded")
	}
}

func TestReassembleRejectsTrailingMissingFragment(t *testing.T) {
	pkt := v2.BuildRequest(testContentName, 1, bigPayload(t), v2.FixtureFlowID(1, ""))
	fragments, err := v2.FragmentPacket(pkt, v2.DefaultMTU)
	if err != nil {
		t.Fatalf("FragmentPacket: %v", err)
	}
	if len(fragments) < 2 {
		t.Fatalf("expected >= 2 fragments, got %d", len(fragments))
	}
	// Drop the final fragment so seqNum has no gap (0..n-2) but count < seqLen.
	truncated := fragments[:len(fragments)-1]
	if _, err := v2.ReassembleFragments(truncated); err == nil {
		t.Fatal("ReassembleFragments with trailing missing fragment succeeded")
	} else if !strings.Contains(err.Error(), "missing fragments") {
		t.Errorf("error = %q, want missing fragments", err)
	}
}
