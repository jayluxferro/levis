package v2

import "golang.org/x/crypto/blake2b"

// Blake2b224 hashes input to a 28-byte Blake2b-224 digest. This is
// the canonical content hash used for ndnPayloadHash. New cannot fail
// for digest size 28 with a nil key.
func Blake2b224(input []byte) [28]byte {
	h, _ := blake2b.New(28, nil)
	h.Write(input)
	var out [28]byte
	copy(out[:], h.Sum(nil))
	return out
}

// InternetChecksum16 computes the RFC 1071 Internet Checksum — the
// 16-bit one's-complement sum of big-endian 16-bit words, with
// carry fold-back. It is byte-for-byte identical to the canonical
// TypeScript implementation in levis-ts-client/src/checksum.ts.
func InternetChecksum16(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ContentHash hashes a human-readable content name to its 28-byte
// Blake2b-224 digest. Content names are never transmitted on the
// wire — only their hash appears in packet headers.
func ContentHash(name string) [28]byte {
	return Blake2b224([]byte(name))
}
