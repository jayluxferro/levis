package v2

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

const (
	// DefaultChannelID is the default channel identity used in the
	// authenticated envelope.
	DefaultChannelID = "p2p-icn"
	// DefaultReplayWindowSize is the default sliding window of seen
	// nonces.
	DefaultReplayWindowSize = 32
)

// AuthenticatedChannel wraps Levis packets in an HMAC-SHA256 envelope
// for integrity and replay protection (SPEC-levis-unification.md
// §1.7). The envelope is canonical JSON (sorted keys, no whitespace):
//
//	{"channel_id":"...","nonce":"...","packet_hex":"...","mac":"..."}
//
// The MAC is HMAC-SHA256 over the canonical JSON of
// {channel_id, nonce, packet_hex}, keyed with the shared secret.
// Nonces are tracked in a bounded sliding window to reject replays.
type AuthenticatedChannel struct {
	mu               sync.Mutex
	secret           []byte
	channelID        string
	replayWindowSize int
	seenNonces       []string
}

// NewAuthenticatedChannel creates an authenticated channel keyed with
// secret. An empty channelID defaults to "p2p-icn"; a non-positive
// replayWindowSize defaults to 32. The caller must supply a non-empty
// secret — the envelope MAC is only as strong as its key.
func NewAuthenticatedChannel(secret []byte, channelID string, replayWindowSize int) *AuthenticatedChannel {
	if channelID == "" {
		channelID = DefaultChannelID
	}
	if replayWindowSize < 1 {
		replayWindowSize = DefaultReplayWindowSize
	}
	return &AuthenticatedChannel{
		secret:           append([]byte(nil), secret...),
		channelID:        channelID,
		replayWindowSize: replayWindowSize,
	}
}

// canonicalJSON serializes an object with sorted keys and no
// whitespace — the canonical envelope encoding. Marshal cannot fail
// for map[string]string values.
func canonicalJSON(fields map[string]string) []byte {
	b, _ := json.Marshal(fields)
	return b
}

// mac computes the HMAC-SHA256 digest (hex) over the canonical JSON
// of {channel_id, nonce, packet_hex}.
func (ac *AuthenticatedChannel) mac(nonce, packetHex string) string {
	payload := canonicalJSON(map[string]string{
		"channel_id": ac.channelID,
		"nonce":      nonce,
		"packet_hex": packetHex,
	})
	m := hmac.New(sha256.New, ac.secret)
	m.Write(payload)
	return hex.EncodeToString(m.Sum(nil))
}

// Encode wraps a Levis packet in a signed envelope and returns the
// envelope bytes. When nonce is empty, a fresh random nonce is
// generated.
func (ac *AuthenticatedChannel) Encode(pkt *LevisPacket, nonce string) ([]byte, error) {
	if pkt == nil {
		return nil, errors.New("levis: cannot encode a nil packet")
	}
	if nonce == "" {
		generated, err := RandomHex(16)
		if err != nil {
			return nil, fmt.Errorf("levis: generating envelope nonce: %w", err)
		}
		nonce = generated
	}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		return nil, err
	}
	packetHex := hex.EncodeToString(wire)
	return canonicalJSON(map[string]string{
		"channel_id": ac.channelID,
		"nonce":      nonce,
		"packet_hex": packetHex,
		"mac":        ac.mac(nonce, packetHex),
	}), nil
}

// Decode unwraps and verifies an envelope, returning the inner
// LevisPacket. It rejects channel_id mismatches, MAC failures, and
// nonce replays. On success the nonce is added to the sliding window,
// evicting the oldest nonce when the window is full.
func (ac *AuthenticatedChannel) Decode(wire []byte) (*LevisPacket, error) {
	var envelope map[string]any
	if err := json.Unmarshal(wire, &envelope); err != nil {
		return nil, fmt.Errorf("authenticated envelope is not valid JSON: %w", err)
	}
	if envelope == nil {
		return nil, errors.New("authenticated envelope must be a JSON object")
	}

	channelID, _ := envelope["channel_id"].(string)
	if channelID != ac.channelID {
		return nil, errors.New("authenticated envelope channel_id mismatch")
	}
	nonce, _ := envelope["nonce"].(string)
	if nonce == "" {
		return nil, errors.New("authenticated envelope nonce must be a non-empty string")
	}
	packetHex, _ := envelope["packet_hex"].(string)
	if packetHex == "" {
		return nil, errors.New("authenticated envelope packet_hex must be a non-empty string")
	}
	mac, _ := envelope["mac"].(string)
	if mac == "" {
		return nil, errors.New("authenticated envelope mac must be a non-empty string")
	}

	expected := ac.mac(nonce, packetHex)
	if !hmac.Equal([]byte(mac), []byte(expected)) {
		return nil, errors.New("authenticated envelope MAC verification failed")
	}

	ac.mu.Lock()
	defer ac.mu.Unlock()
	for _, seen := range ac.seenNonces {
		if seen == nonce {
			return nil, errors.New("authenticated envelope nonce replay detected")
		}
	}
	ac.seenNonces = append(ac.seenNonces, nonce)
	overflow := len(ac.seenNonces) - ac.replayWindowSize
	if overflow > 0 {
		ac.seenNonces = ac.seenNonces[overflow:]
	}

	raw, err := hex.DecodeString(packetHex)
	if err != nil {
		return nil, fmt.Errorf("authenticated envelope packet_hex is not valid hex: %w", err)
	}
	return ParsePacket(raw)
}
