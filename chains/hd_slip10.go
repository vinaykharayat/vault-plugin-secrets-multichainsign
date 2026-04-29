package chains

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
)

// DeriveEd25519 walks a SLIP-0010 path for ed25519 (hardened-only) from a
// master seed. Returns the 32-byte ed25519 seed at the terminal path —
// consumed directly by ed25519.NewKeyFromSeed.
//
// Every segment must be hardened; SLIP-0010 ed25519 does not support
// non-hardened derivation. This matches wallet-sweeper's ed25519-hd-key
// behavior.
func DeriveEd25519(seed []byte, path string) ([]byte, error) {
	indices, hardened, err := ParsePath(path)
	if err != nil {
		return nil, err
	}
	for i, h := range hardened {
		if !h {
			return nil, fmt.Errorf("ed25519 derivation requires all segments hardened; segment %d is not", i)
		}
	}

	mac := hmac.New(sha512.New, []byte("ed25519 seed"))
	mac.Write(seed)
	I := mac.Sum(nil)
	key := append([]byte(nil), I[:32]...)
	chainCode := append([]byte(nil), I[32:]...)

	buf := make([]byte, 1+32+4)
	for _, idx := range indices {
		buf[0] = 0x00
		copy(buf[1:33], key)
		binary.BigEndian.PutUint32(buf[33:], idx|0x80000000)

		mac := hmac.New(sha512.New, chainCode)
		mac.Write(buf)
		I := mac.Sum(nil)

		// zero old key bytes before overwriting the slice header
		zeroBytes(key)
		zeroBytes(chainCode)
		key = append([]byte(nil), I[:32]...)
		chainCode = append([]byte(nil), I[32:]...)
	}
	// caller owns returned key and is expected to zero it after use
	zeroBytes(chainCode)
	zeroBytes(buf)
	return key, nil
}
