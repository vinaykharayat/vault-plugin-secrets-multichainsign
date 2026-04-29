package chains

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/mr-tron/base58"
	"github.com/openbao/openbao/sdk/v2/framework"
	"golang.org/x/crypto/sha3"
)

func init() { Register(&tron{}) }

type tron struct{}

const tronAddressPrefix byte = 0x41

func (tron) Type() ChainType { return ChainTron }

func (tron) CreateFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"privateKey": {
			Type:        framework.TypeString,
			Description: "Hex-encoded secp256k1 private key (64 chars). If present, imports rather than generates.",
			Default:     "",
		},
	}
}

func (tron) SignFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"rawDataHex": {
			Type: framework.TypeString,
			Description: "Hex-encoded serialized Transaction.raw_data protobuf. " +
				"Typically obtained from TronGrid /wallet/createtransaction or a full-node RPC.",
		},
	}
}

func (tron) ValidateAddress(addr string) (string, error) {
	raw, err := base58.Decode(addr)
	if err != nil {
		return "", fmt.Errorf("tron address is not valid base58")
	}
	if len(raw) != 25 {
		return "", fmt.Errorf("tron address must decode to 25 bytes, got %d", len(raw))
	}
	payload, checksum := raw[:21], raw[21:]
	if payload[0] != tronAddressPrefix {
		return "", fmt.Errorf("tron address must begin with 0x41 (mainnet)")
	}
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	if !bytes.Equal(h2[:4], checksum) {
		return "", fmt.Errorf("tron address checksum mismatch")
	}
	return addr, nil
}

func tronAddressFromPublicKey(pub *ecdsa.PublicKey) string {
	pubBytes := crypto.FromECDSAPub(pub) // 65 bytes: 0x04 || X || Y
	h := sha3.NewLegacyKeccak256()
	h.Write(pubBytes[1:])
	ethAddr := h.Sum(nil)[12:] // last 20 bytes

	payload := make([]byte, 21)
	payload[0] = tronAddressPrefix
	copy(payload[1:], ethAddr)

	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	full := append(payload, h2[:4]...)
	return base58.Encode(full)
}

func (tron) CreateAccount(fields *framework.FieldData) (*Account, error) {
	keyInput := strings.TrimPrefix(fields.Get("privateKey").(string), "0x")

	var priv *ecdsa.PrivateKey
	var err error
	var privHex string
	if keyInput != "" {
		if len(keyInput) != 64 {
			return nil, fmt.Errorf("privateKey must be a 32-byte (64-hex-char) string")
		}
		priv, err = crypto.HexToECDSA(keyInput)
		if err != nil {
			return nil, fmt.Errorf("Error reconstructing private key from input hex")
		}
		privHex = keyInput
	} else {
		priv, err = crypto.GenerateKey()
		if err != nil {
			return nil, err
		}
		privHex = hex.EncodeToString(crypto.FromECDSA(priv))
	}

	pub := priv.Public().(*ecdsa.PublicKey)
	pubBytes := crypto.FromECDSAPub(pub)
	address := tronAddressFromPublicKey(pub)

	defer func() {
		if priv.D != nil {
			b := priv.D.Bits()
			for i := range b {
				b[i] = 0
			}
		}
	}()

	return &Account{
		Chain:      ChainTron,
		Address:    address,
		PrivateKey: privHex,
		PublicKey:  hex.EncodeToString(pubBytes[1:]), // strip SEC1 0x04 prefix
	}, nil
}

func (tron) Sign(acct *Account, fields *framework.FieldData) (*SignedTx, error) {
	rawHex := strings.TrimPrefix(fields.Get("rawDataHex").(string), "0x")
	if rawHex == "" {
		return nil, fmt.Errorf("rawDataHex is required")
	}
	rawData, err := hex.DecodeString(rawHex)
	if err != nil {
		return nil, fmt.Errorf("rawDataHex is not valid hex")
	}

	priv, err := crypto.HexToECDSA(acct.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("stored private key is not valid hex")
	}
	defer func() {
		if priv.D != nil {
			b := priv.D.Bits()
			for i := range b {
				b[i] = 0
			}
		}
	}()

	txIDBytes := sha256.Sum256(rawData)
	// go-ethereum's crypto.Sign produces 65 bytes [R || S || V] where V is 0 or 1.
	// Tron expects V in {0, 1} (NOT 27/28 like EIP-155 encoding), so use the raw output directly.
	sig, err := crypto.Sign(txIDBytes[:], priv)
	if err != nil {
		return nil, err
	}

	// Manually encode the outer Transaction protobuf. Schema:
	//   message Transaction { TransactionRaw raw_data = 1; repeated bytes signature = 2; ... }
	// In wire format, field 1 (raw_data) is length-delimited nested message (tag=0x0a);
	// field 2 (signature) is length-delimited bytes, repeated (tag=0x12).
	var buf bytes.Buffer
	buf.WriteByte(0x0a) // field 1, wire type 2
	writeVarint(&buf, uint64(len(rawData)))
	buf.Write(rawData)
	buf.WriteByte(0x12) // field 2, wire type 2
	writeVarint(&buf, uint64(len(sig)))
	buf.Write(sig)

	return &SignedTx{
		TxID:     hex.EncodeToString(txIDBytes[:]),
		RawTx:    hex.EncodeToString(buf.Bytes()),
		Encoding: "hex",
	}, nil
}

func writeVarint(w *bytes.Buffer, v uint64) {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	w.Write(buf[:n])
}
