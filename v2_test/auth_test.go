package v2_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jayluxferro/levis/v2"
)

const testSecret = "shared-secret"

func newChannel(t *testing.T, window int) *v2.AuthenticatedChannel {
	t.Helper()
	return v2.NewAuthenticatedChannel([]byte(testSecret), "", window)
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	ac := newChannel(t, 0)
	packets := []*v2.LevisPacket{
		v2.BuildDiscovery("ndn/local/sensor", 0),
		v2.BuildRequest("ndn/local/sensor", 1, "telemetry/latest", v2.FixtureFlowID(1, "")),
		v2.BuildResponse("ndn/local/sensor", 1, "temperature=25.0", v2.FixtureFlowID(1, "")),
		v2.BuildAck("ndn/local/sensor", 1, v2.FixtureFlowID(1, "")),
	}
	for i, original := range packets {
		envelope, err := ac.Encode(original, "")
		if err != nil {
			t.Fatalf("case %d Encode: %v", i, err)
		}
		decoded, err := ac.Decode(envelope)
		if err != nil {
			t.Fatalf("case %d Decode: %v", i, err)
		}
		assertSamePacket(t, original, decoded)
	}
}

func assertSamePacket(t *testing.T, want, got *v2.LevisPacket) {
	t.Helper()
	if got.NdnPayloadHash != want.NdnPayloadHash {
		t.Errorf("NdnPayloadHash mismatch: %x != %x", got.NdnPayloadHash, want.NdnPayloadHash)
	}
	if got.MsgType != want.MsgType {
		t.Errorf("MsgType mismatch: %d != %d", got.MsgType, want.MsgType)
	}
	if got.SeqNum != want.SeqNum {
		t.Errorf("SeqNum mismatch: %d != %d", got.SeqNum, want.SeqNum)
	}
	if got.SeqLen != want.SeqLen {
		t.Errorf("SeqLen mismatch: %d != %d", got.SeqLen, want.SeqLen)
	}
	if !bytes.Equal(got.OptionalData, want.OptionalData) {
		t.Errorf("OptionalData mismatch: %q != %q", got.OptionalData, want.OptionalData)
	}
}

func TestEnvelopeStructure(t *testing.T) {
	ac := newChannel(t, 0)
	pkt := v2.BuildRequest(testContentName, 7, "telemetry/latest", v2.FixtureFlowID(7, ""))
	nonce := "deadbeefcafebabe"
	envelope, err := ac.Encode(pkt, nonce)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	var fields map[string]any
	if err := json.Unmarshal(envelope, &fields); err != nil {
		t.Fatalf("envelope is not valid JSON: %v", err)
	}

	// Exactly the four canonical fields.
	if len(fields) != 4 {
		t.Errorf("envelope has %d fields, want 4: %v", len(fields), keys(fields))
	}
	for _, key := range []string{"channel_id", "nonce", "packet_hex", "mac"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("envelope missing field %q", key)
		}
	}
	if fields["channel_id"] != "p2p-icn" {
		t.Errorf("channel_id = %v, want p2p-icn", fields["channel_id"])
	}
	if fields["nonce"] != nonce {
		t.Errorf("nonce = %v, want %s", fields["nonce"], nonce)
	}
	mac, _ := fields["mac"].(string)
	if len(mac) != 64 { // SHA-256 hex
		t.Errorf("mac length = %d, want 64", len(mac))
	}
	packetHex, _ := fields["packet_hex"].(string)
	wire, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatalf("packet_hex is not hex: %v", err)
	}
	parsed, err := v2.ParsePacket(wire)
	if err != nil {
		t.Fatalf("packet_hex does not decode to a packet: %v", err)
	}
	assertSamePacket(t, pkt, parsed)
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestEncodeGeneratesNonce(t *testing.T) {
	ac := newChannel(t, 0)
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	e1, err := ac.Encode(pkt, "")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	e2, err := ac.Encode(pkt, "")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if bytes.Equal(e1, e2) {
		t.Error("two encodes with generated nonces produced identical envelopes")
	}
	// Both still decode (distinct nonces).
	if _, err := ac.Decode(e1); err != nil {
		t.Fatalf("Decode(e1): %v", err)
	}
	if _, err := ac.Decode(e2); err != nil {
		t.Fatalf("Decode(e2): %v", err)
	}
}

func TestDecodeRejectsMACFailure(t *testing.T) {
	ac := newChannel(t, 0)
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	envelope, err := ac.Encode(pkt, "nonce-1")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// Tamper the packet_hex field: the envelope remains valid JSON
	// but the MAC no longer matches.
	var fields map[string]any
	if err := json.Unmarshal(envelope, &fields); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	fields["packet_hex"] = strings.Repeat("00", 40) + "ff"
	tampered, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal tampered envelope: %v", err)
	}

	if _, err := ac.Decode(tampered); err == nil {
		t.Fatal("Decode accepted a tampered envelope")
	} else if !strings.Contains(err.Error(), "MAC verification failed") {
		t.Errorf("error = %q, want MAC verification failure", err)
	}
}

func TestDecodeRejectsTamperedMAC(t *testing.T) {
	ac := newChannel(t, 0)
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	envelope, err := ac.Encode(pkt, "nonce-1")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(envelope, &fields); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	mac, _ := fields["mac"].(string)
	flip := []byte(mac)
	flip[0] ^= 0x01
	fields["mac"] = string(flip)
	tampered, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal tampered envelope: %v", err)
	}
	if _, err := ac.Decode(tampered); err == nil {
		t.Fatal("Decode accepted an envelope with a tampered MAC")
	}
}

func TestDecodeRejectsChannelIDMismatch(t *testing.T) {
	sender := v2.NewAuthenticatedChannel([]byte(testSecret), "channel-a", 0)
	receiver := v2.NewAuthenticatedChannel([]byte(testSecret), "channel-b", 0)
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	envelope, err := sender.Encode(pkt, "nonce-1")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := receiver.Decode(envelope); err == nil {
		t.Fatal("Decode accepted an envelope for a different channel")
	} else if !strings.Contains(err.Error(), "channel_id mismatch") {
		t.Errorf("error = %q, want channel_id mismatch", err)
	}
}

func TestNonceReplayRejected(t *testing.T) {
	ac := newChannel(t, 0)
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	envelope, err := ac.Encode(pkt, "nonce-42")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := ac.Decode(envelope); err != nil {
		t.Fatalf("first Decode: %v", err)
	}
	if _, err := ac.Decode(envelope); err == nil {
		t.Fatal("Decode accepted a replayed nonce")
	} else if !strings.Contains(err.Error(), "nonce replay detected") {
		t.Errorf("error = %q, want nonce replay detection", err)
	}
}

func TestReplayWindowEviction(t *testing.T) {
	ac := newChannel(t, 2)
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	envs := make([][]byte, 3)
	for i := range envs {
		env, err := ac.Encode(pkt, "")
		if err != nil {
			t.Fatalf("Encode %d: %v", i, err)
		}
		envs[i] = env
		if _, err := ac.Decode(env); err != nil {
			t.Fatalf("Decode %d: %v", i, err)
		}
	}

	// Window trace with replayWindowSize=2:
	//   decode e1 -> [n1]
	//   decode e2 -> [n1, n2]
	//   decode e3 -> [n1, n2, n3] -> evict n1 -> [n2, n3]
	//   decode e1 -> n1 evicted, replayed, re-added -> [n3, n1]
	//   decode e3 -> n3 still in the window -> REJECTED
	//   decode e2 -> n2 evicted by the re-add -> accepted again
	if _, err := ac.Decode(envs[0]); err != nil {
		t.Errorf("Decode(e1, first pass) = %v, want nil", err)
	}
	if _, err := ac.Decode(envs[1]); err != nil {
		t.Errorf("Decode(e2, first pass) = %v, want nil", err)
	}
	if _, err := ac.Decode(envs[2]); err != nil {
		t.Errorf("Decode(e3, first pass) = %v, want nil", err)
	}
	// n1 was evicted: replaying it is accepted and re-adds it.
	if _, err := ac.Decode(envs[0]); err != nil {
		t.Errorf("Decode(replay of evicted n1) = %v, want nil", err)
	}
	// n3 is still inside the bounded window.
	if _, err := ac.Decode(envs[2]); err == nil {
		t.Error("Decode(replay of n3) = nil, want replay rejection")
	}
	// n2 fell out of the window when n1 was re-added.
	if _, err := ac.Decode(envs[1]); err != nil {
		t.Errorf("Decode(replay of evicted n2) = %v, want nil", err)
	}
}

func TestDecodeRejectsMalformedEnvelope(t *testing.T) {
	ac := newChannel(t, 0)
	cases := []struct {
		name string
		wire string
	}{
		{"not_json", `{`},
		{"empty_object", `{}`},
		{"missing_nonce", `{"channel_id":"p2p-icn","packet_hex":"00","mac":"00"}`},
		{"missing_packet_hex", `{"channel_id":"p2p-icn","nonce":"n","mac":"00"}`},
		{"missing_mac", `{"channel_id":"p2p-icn","nonce":"n","packet_hex":"00"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ac.Decode([]byte(tc.wire)); err == nil {
				t.Fatal("Decode accepted a malformed envelope")
			}
		})
	}
}

func TestDifferentSecretsReject(t *testing.T) {
	sender := v2.NewAuthenticatedChannel([]byte("secret-a"), "", 0)
	receiver := v2.NewAuthenticatedChannel([]byte("secret-b"), "", 0)
	pkt := v2.BuildRequest(testContentName, 1, "telemetry/latest", v2.FixtureFlowID(1, ""))
	envelope, err := sender.Encode(pkt, "nonce-1")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := receiver.Decode(envelope); err == nil {
		t.Fatal("Decode accepted an envelope signed with a different secret")
	}
}
