package v2

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// BuildDiscovery constructs a DiscoveryRequest packet for the given
// content name. The name is hashed to its 28-byte Blake2b-224 digest;
// the readable string never appears on the wire.
func BuildDiscovery(name string, seq uint32) *LevisPacket {
	return buildPacket(DiscoveryRequest, name, seq, map[string]any{"probe": true})
}

// BuildRequest constructs a Request packet for the given content name
// and interest. When flowID is empty a fresh flow identity is
// generated.
func BuildRequest(name string, seq uint32, interest string, flowID string) *LevisPacket {
	if flowID == "" {
		flowID = NewFlowID()
	}
	return buildPacket(Request, name, seq, map[string]any{
		"interest": interest,
		"flow_id":  flowID,
	})
}

// BuildResponse constructs a Response packet carrying data for the
// given content name and flow. When flowID is empty a fresh flow
// identity is generated.
func BuildResponse(name string, seq uint32, data string, flowID string) *LevisPacket {
	if flowID == "" {
		flowID = NewFlowID()
	}
	return buildPacket(Response, name, seq, map[string]any{
		"data":    data,
		"flow_id": flowID,
	})
}

// BuildAck constructs the terminal Acknowledgment packet for the
// given content name and flow. When flowID is empty a fresh flow
// identity is generated.
func BuildAck(name string, seq uint32, flowID string) *LevisPacket {
	if flowID == "" {
		flowID = NewFlowID()
	}
	return buildPacket(Acknowledgment, name, seq, map[string]any{
		"ok":      true,
		"flow_id": flowID,
	})
}

// buildPacket hashes the content name, encodes the payload as
// canonical JSON (sorted keys, no whitespace), and finalizes the
// internet checksum.
func buildPacket(msgType LevisType, name string, seq uint32, payload map[string]any) *LevisPacket {
	optional, _ := json.Marshal(payload)
	pkt := &LevisPacket{
		NdnPayloadHash: ContentHash(name),
		MsgType:        msgType,
		SeqNum:         seq,
		SeqLen:         1,
		OptionalData:   optional,
	}
	// Finalize the checksum field (cannot fail for valid types).
	_, _ = pkt.MarshalBinary()
	return pkt
}

// NewFlowID generates a fresh flow identity: "flow-" followed by a
// 128-bit random hex string.
func NewFlowID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		// crypto/rand failures are unrecoverable; fall back to a
		// time-derived identity so callers always get a usable ID.
		return fmt.Sprintf("flow-%d", time.Now().UnixNano())
	}
	return "flow-" + hex.EncodeToString(raw)
}

// FixtureFlowID produces the deterministic flow identity used by the
// cross-language test fixtures: "flow-<seq><suffix>".
func FixtureFlowID(seq int, suffix string) string {
	return "flow-" + strconv.Itoa(seq) + suffix
}

// RandomHex returns n random bytes hex-encoded, suitable for nonces
// and identifiers.
func RandomHex(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
