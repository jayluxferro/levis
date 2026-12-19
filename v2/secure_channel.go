package v2

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// AEADVersion is the wire version byte for BinarySecureChannel frames.
	AEADVersion byte = 0x01
	// AEADHeaderSize is 1 (version) + 4 (channel hash) + 4 (salt) + 8 (counter).
	AEADHeaderSize = 17
	// AEADTagSize is the 16-byte Poly1305 authentication tag.
	AEADTagSize = chacha20poly1305.Overhead
	// AEADOverheadBytes is the fixed 33-byte wire overhead of BinarySecureChannel.
	AEADOverheadBytes = AEADHeaderSize + AEADTagSize
	// AEADReplayWindow is the 64-packet RFC 6479 sliding replay window width.
	AEADReplayWindow = 64
)

// BinarySecureChannel wraps Levis packets in a compact 33-byte-overhead
// ChaCha20-Poly1305 AEAD frame with a 64-bit RFC 6479 monotonic sliding-window
// replay filter.
type BinarySecureChannel struct {
	mu           sync.Mutex
	channelID    string
	chHash       [4]byte
	salt         [4]byte
	aeadKey      [32]byte
	sendCounter  uint64
	maxCounter   uint64
	windowBitmap uint64
}

func deriveAEADKey(secret []byte, channelID string) [32]byte {
	h := sha256.New()
	h.Write([]byte("levis-aead-v1|"))
	h.Write([]byte(channelID))
	h.Write([]byte("|"))
	h.Write(secret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// NewBinarySecureChannel creates a compact binary AEAD channel. If salt is nil,
// 4 cryptographically random bytes are generated.
func NewBinarySecureChannel(secret []byte, channelID string, salt []byte) (*BinarySecureChannel, error) {
	if len(secret) == 0 {
		return nil, errors.New("binary secure channel secret must not be empty")
	}
	if channelID == "" {
		channelID = DefaultChannelID
	}
	var s [4]byte
	if salt == nil {
		if _, err := rand.Read(s[:]); err != nil {
			return nil, fmt.Errorf("generate AEAD salt: %w", err)
		}
	} else {
		if len(salt) != 4 {
			return nil, fmt.Errorf("AEAD salt must be 4 bytes, got %d", len(salt))
		}
		copy(s[:], salt)
	}
	fullHash := Blake2b224([]byte(channelID))
	var chHash [4]byte
	copy(chHash[:], fullHash[:4])

	return &BinarySecureChannel{
		channelID: channelID,
		chHash:    chHash,
		salt:      s,
		aeadKey:   deriveAEADKey(secret, channelID),
	}, nil
}

// Encode encrypts and authenticates pkt using the next monotonic counter.
func (c *BinarySecureChannel) Encode(pkt *LevisPacket) ([]byte, error) {
	c.mu.Lock()
	c.sendCounter++
	ctr := c.sendCounter
	salt := c.salt
	c.mu.Unlock()
	return c.EncodeWithParams(pkt, ctr, salt[:])
}

// EncodeWithParams encrypts and authenticates pkt with explicit counter (>= 1)
// and 4-byte salt (useful for deterministic cross-language fixture verification).
func (c *BinarySecureChannel) EncodeWithParams(pkt *LevisPacket, counter uint64, salt []byte) ([]byte, error) {
	if counter == 0 {
		return nil, errors.New("AEAD counter must be >= 1")
	}
	if len(salt) != 4 {
		return nil, fmt.Errorf("AEAD salt must be 4 bytes, got %d", len(salt))
	}
	plaintext, err := pkt.MarshalBinary()
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(c.aeadKey[:])
	if err != nil {
		return nil, err
	}

	header := make([]byte, AEADHeaderSize)
	header[0] = AEADVersion
	copy(header[1:5], c.chHash[:])
	copy(header[5:9], salt)
	binary.BigEndian.PutUint64(header[9:17], counter)

	nonce := header[5:17]
	out := make([]byte, AEADHeaderSize, AEADHeaderSize+len(plaintext)+AEADTagSize)
	copy(out, header)
	out = aead.Seal(out, nonce, plaintext, header)
	return out, nil
}

func (c *BinarySecureChannel) checkReplayLocked(counter uint64) error {
	if counter == 0 {
		return errors.New("AEAD counter must be >= 1")
	}
	if c.maxCounter == 0 {
		return nil
	}
	if counter <= c.maxCounter {
		delta := c.maxCounter - counter
		if delta >= AEADReplayWindow {
			return errors.New("AEAD counter outside 64-packet replay window")
		}
		if (c.windowBitmap>>delta)&1 != 0 {
			return errors.New("AEAD counter replay detected")
		}
	}
	return nil
}

func (c *BinarySecureChannel) acceptCounterLocked(counter uint64) {
	if c.maxCounter == 0 {
		c.maxCounter = counter
		c.windowBitmap = 1
		return
	}
	if counter > c.maxCounter {
		shift := counter - c.maxCounter
		if shift >= AEADReplayWindow {
			c.windowBitmap = 1
		} else {
			c.windowBitmap = (c.windowBitmap << shift) | 1
		}
		c.maxCounter = counter
		return
	}
	delta := c.maxCounter - counter
	c.windowBitmap |= uint64(1) << delta
}

// Decode verifies channel binding, 64-packet replay window, and Poly1305 tag,
// then decrypts and parses the inner Levis packet.
func (c *BinarySecureChannel) Decode(wire []byte) (*LevisPacket, error) {
	if len(wire) < AEADOverheadBytes+FixedHeaderSize {
		return nil, fmt.Errorf("AEAD frame too short: %d bytes (minimum %d)", len(wire), AEADOverheadBytes+FixedHeaderSize)
	}
	if wire[0] != AEADVersion {
		return nil, fmt.Errorf("unsupported AEAD frame version: %d", wire[0])
	}
	if subtle.ConstantTimeCompare(wire[1:5], c.chHash[:]) != 1 {
		return nil, errors.New("AEAD frame channel_id mismatch")
	}
	counter := binary.BigEndian.Uint64(wire[9:17])

	c.mu.Lock()
	if err := c.checkReplayLocked(counter); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	c.mu.Unlock()

	aead, err := chacha20poly1305.New(c.aeadKey[:])
	if err != nil {
		return nil, err
	}
	header := wire[:AEADHeaderSize]
	nonce := wire[5:17]
	plaintext, err := aead.Open(nil, nonce, wire[AEADHeaderSize:], header)
	if err != nil {
		return nil, errors.New("AEAD authentication failed")
	}

	c.mu.Lock()
	if err := c.checkReplayLocked(counter); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	c.acceptCounterLocked(counter)
	c.mu.Unlock()

	return ParsePacket(plaintext)
}
