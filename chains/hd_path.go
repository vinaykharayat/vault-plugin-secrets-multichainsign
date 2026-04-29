package chains

import (
	"fmt"
	"strconv"
	"strings"
)

// ParsePath parses a BIP-32 derivation path in the form `m/44'/60'/0'/0/0`.
// A trailing apostrophe marks a hardened segment; the returned index does NOT
// include the 0x80000000 hardening bit — callers apply that based on the flag.
//
// Rejects: missing leading 'm', empty segments, non-numeric segments, indices
// greater than or equal to 0x80000000 (the pre-hardening maximum), and the 'H'
// suffix (accept only ' for hardening to keep parity with wallet-sweeper).
func ParsePath(s string) (indices []uint32, hardened []bool, err error) {
	if s == "" {
		return nil, nil, fmt.Errorf("path is empty")
	}
	parts := strings.Split(s, "/")
	if parts[0] != "m" {
		return nil, nil, fmt.Errorf("path must start with m/")
	}
	parts = parts[1:]
	if len(parts) == 0 {
		return []uint32{}, []bool{}, nil
	}
	indices = make([]uint32, 0, len(parts))
	hardened = make([]bool, 0, len(parts))
	for i, seg := range parts {
		if seg == "" {
			return nil, nil, fmt.Errorf("path segment %d is empty", i)
		}
		h := false
		if strings.HasSuffix(seg, "'") {
			h = true
			seg = strings.TrimSuffix(seg, "'")
		} else if strings.HasSuffix(seg, "H") || strings.HasSuffix(seg, "h") {
			return nil, nil, fmt.Errorf("path segment %d uses 'H' suffix; use ' for hardened", i)
		}
		n, parseErr := strconv.ParseUint(seg, 10, 64)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("path segment %d is not numeric: %q", i, seg)
		}
		if n >= 0x80000000 {
			return nil, nil, fmt.Errorf("path segment %d index %d exceeds max 0x80000000", i, n)
		}
		indices = append(indices, uint32(n))
		hardened = append(hardened, h)
	}
	return indices, hardened, nil
}
