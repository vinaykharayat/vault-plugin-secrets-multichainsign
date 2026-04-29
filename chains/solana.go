package chains

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/mr-tron/base58"
	"github.com/openbao/openbao/sdk/v2/framework"
)

func init() { Register(&solana{}) }

type solana struct{}

func (solana) Type() ChainType { return ChainSolana }

func (solana) CreateFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"privateKey": {
			Type:        framework.TypeString,
			Description: "Hex-encoded 32-byte ed25519 seed. If present, imports rather than generates.",
			Default:     "",
		},
	}
}

func (solana) SignFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"message": {
			Type: framework.TypeString,
			Description: "Base64-encoded compiled Solana message bytes (caller constructs the message client-side, " +
				"including recentBlockhash and instructions). The account's pubkey must be the first signer. " +
				"Only single-signer messages are supported.",
		},
	}
}

func (solana) ValidateAddress(addr string) (string, error) {
	raw, err := base58.Decode(addr)
	if err != nil {
		return "", fmt.Errorf("solana address is not valid base58")
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("solana address must decode to 32 bytes, got %d", len(raw))
	}
	return addr, nil
}

func (solana) CreateAccount(fields *framework.FieldData) (*Account, error) {
	var seed []byte
	keyInput := strings.TrimPrefix(fields.Get("privateKey").(string), "0x")
	if keyInput != "" {
		raw, err := hex.DecodeString(keyInput)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("privateKey must be a 32-byte (64-hex-char) ed25519 seed")
		}
		seed = raw
	} else {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
	}
	defer zeroBytes(seed)

	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	return &Account{
		Chain:      ChainSolana,
		Address:    base58.Encode(pub),
		PrivateKey: hex.EncodeToString(seed),
		PublicKey:  hex.EncodeToString(pub),
	}, nil
}

func (solana) Sign(acct *Account, fields *framework.FieldData) (*SignedTx, error) {
	msgB64 := fields.Get("message").(string)
	if msgB64 == "" {
		return nil, fmt.Errorf("message is required")
	}
	msg, err := base64.StdEncoding.DecodeString(msgB64)
	if err != nil {
		return nil, fmt.Errorf("message is not valid base64")
	}
	if len(msg) < 3 {
		return nil, fmt.Errorf("message too short")
	}

	// Detect v0/legacy and read numRequiredSignatures.
	// Versioned messages start with (0x80 | version); legacy messages start directly with numRequiredSignatures.
	var numSigs uint8
	if msg[0]&0x80 != 0 {
		numSigs = msg[1]
	} else {
		numSigs = msg[0]
	}
	if numSigs != 1 {
		return nil, fmt.Errorf("only single-signer messages are supported (numRequiredSignatures=%d)", numSigs)
	}

	// Verify the account's pubkey appears as the first signing account in the message header.
	// For legacy messages: header is numRequiredSignatures || numReadonlySigned || numReadonlyUnsigned,
	// followed by a compact-u16 account keys length, then the keys themselves.
	headerOffset := 0
	if msg[0]&0x80 != 0 {
		headerOffset = 1
	}
	if len(msg) < headerOffset+3 {
		return nil, fmt.Errorf("message header truncated")
	}
	keysStart := headerOffset + 3
	keysLen, consumed, err := readCompactU16(msg[keysStart:])
	if err != nil {
		return nil, fmt.Errorf("cannot read account keys length: %w", err)
	}
	if keysLen < 1 {
		return nil, fmt.Errorf("message has no account keys")
	}
	firstKeyStart := keysStart + consumed
	if len(msg) < firstKeyStart+32 {
		return nil, fmt.Errorf("message truncated before first account key")
	}
	firstKey := msg[firstKeyStart : firstKeyStart+32]

	seed, err := hex.DecodeString(strings.TrimPrefix(acct.PrivateKey, "0x"))
	if err != nil || len(seed) != 32 {
		return nil, fmt.Errorf("stored private key is not a valid 32-byte hex seed")
	}
	defer zeroBytes(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	if !bytes.Equal(firstKey, pub) {
		return nil, fmt.Errorf("account pubkey is not the first signer in the message")
	}

	sig := ed25519.Sign(priv, msg)

	// Build signed tx: compactU16(1) || signature(64) || message.
	var out bytes.Buffer
	writeCompactU16(&out, uint16(numSigs))
	out.Write(sig)
	out.Write(msg)

	return &SignedTx{
		TxID:     base58.Encode(sig), // Solana convention: tx signature is the first signature, base58.
		RawTx:    base64.StdEncoding.EncodeToString(out.Bytes()),
		Encoding: "base64",
	}, nil
}

// readCompactU16 parses Solana's shortvec encoding used for vector lengths.
// Returns the value, the number of bytes consumed, and an error.
func readCompactU16(b []byte) (uint16, int, error) {
	var val uint16
	for i := 0; i < 3; i++ {
		if i >= len(b) {
			return 0, 0, fmt.Errorf("truncated compact-u16")
		}
		c := b[i]
		val |= uint16(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return val, i + 1, nil
		}
	}
	return 0, 0, fmt.Errorf("compact-u16 too long")
}

func writeCompactU16(w *bytes.Buffer, v uint16) {
	for {
		if v < 0x80 {
			w.WriteByte(byte(v))
			return
		}
		w.WriteByte(byte(v&0x7f) | 0x80)
		v >>= 7
	}
}
