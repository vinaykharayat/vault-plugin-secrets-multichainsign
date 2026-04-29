package chains

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/mr-tron/base58"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/stretchr/testify/assert"
)

// fieldData constructs a FieldData from raw values using the signer's own schema.
// Mirrors what the plugin framework would build from a real request.
func fieldData(schema map[string]*framework.FieldSchema, raw map[string]interface{}) *framework.FieldData {
	return &framework.FieldData{Raw: raw, Schema: schema}
}

// TestEthereumDeterministicAddress reuses the canonical test vector from the original ethsign plugin.
func TestEthereumDeterministicAddress(t *testing.T) {
	e := ethereum{}
	acct, err := e.CreateAccount(fieldData(e.CreateFields(), map[string]interface{}{
		"privateKey": "ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2",
	}))
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	assert.Equal(t, "0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a", acct.Address)
	assert.Equal(t, ChainEthereum, acct.Chain)
}

// TestBitcoinSignRoundtripP2WPKH signs a constructed tx and verifies the resulting
// witness against the prev output script via txscript.Engine — offline validation.
func TestBitcoinSignRoundtripP2WPKH(t *testing.T) {
	b := bitcoin{}

	acct, err := b.CreateAccount(fieldData(b.CreateFields(), map[string]interface{}{
		"network":     "regtest",
		"addressType": "p2wpkh",
	}))
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	params := &chaincfg.RegressionNetParams
	addr, err := btcutil.DecodeAddress(acct.Address, params)
	if err != nil {
		t.Fatalf("DecodeAddress: %v", err)
	}
	prevScript, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatalf("PayToAddrScript: %v", err)
	}

	prevTxID := "0000000000000000000000000000000000000000000000000000000000000001"
	const prevValue int64 = 100_000
	const spendValue int64 = 90_000

	signed, err := b.Sign(acct, fieldData(b.SignFields(), map[string]interface{}{
		"inputs": []interface{}{
			map[string]interface{}{
				"txid":         prevTxID,
				"vout":         uint32(0),
				"value":        prevValue,
				"scriptPubKey": hex.EncodeToString(prevScript),
			},
		},
		"outputs": []interface{}{
			map[string]interface{}{"address": acct.Address, "value": spendValue},
		},
	}))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	txBytes, err := hex.DecodeString(signed.RawTx)
	if err != nil {
		t.Fatalf("decode signed tx: %v", err)
	}
	var msgTx wire.MsgTx
	if err := msgTx.Deserialize(bytes.NewReader(txBytes)); err != nil {
		t.Fatalf("deserialize: %v", err)
	}

	prevFetcher := txscript.NewMultiPrevOutFetcher(nil)
	prevHash, _ := chainhash.NewHashFromStr(prevTxID)
	prevFetcher.AddPrevOut(
		*wire.NewOutPoint(prevHash, 0),
		&wire.TxOut{Value: prevValue, PkScript: prevScript},
	)
	sigHashes := txscript.NewTxSigHashes(&msgTx, prevFetcher)

	engine, err := txscript.NewEngine(
		prevScript, &msgTx, 0,
		txscript.StandardVerifyFlags,
		nil, sigHashes, prevValue, prevFetcher,
	)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := engine.Execute(); err != nil {
		t.Fatalf("signed witness failed verification: %v", err)
	}
}

// TestSolanaSignVerify constructs a minimal legacy message with the generated pubkey
// as the sole required signer, signs it, and verifies the resulting ed25519 signature.
func TestSolanaSignVerify(t *testing.T) {
	s := solana{}

	acct, err := s.CreateAccount(fieldData(s.CreateFields(), map[string]interface{}{}))
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	pub, err := base58.Decode(acct.Address)
	if err != nil || len(pub) != 32 {
		t.Fatalf("bad pubkey decode: %v len=%d", err, len(pub))
	}

	// Minimal legacy message:
	//   0x01 numRequiredSignatures
	//   0x00 numReadonlySigned
	//   0x00 numReadonlyUnsigned
	//   0x01 accountKeysLen (compact-u16)
	//   32-byte pubkey
	//   32-byte zero recentBlockhash
	//   0x00 instructionsLen
	var msg bytes.Buffer
	msg.WriteByte(0x01)
	msg.WriteByte(0x00)
	msg.WriteByte(0x00)
	msg.WriteByte(0x01)
	msg.Write(pub)
	msg.Write(bytes.Repeat([]byte{0}, 32))
	msg.WriteByte(0x00)

	signed, err := s.Sign(acct, fieldData(s.SignFields(), map[string]interface{}{
		"message": base64.StdEncoding.EncodeToString(msg.Bytes()),
	}))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	full, err := base64.StdEncoding.DecodeString(signed.RawTx)
	if err != nil {
		t.Fatalf("decode signed tx: %v", err)
	}
	if full[0] != 1 {
		t.Fatalf("expected 1 signature slot, got %d", full[0])
	}
	sig := full[1:65]
	recovered := full[65:]
	assert.Equal(t, msg.Bytes(), recovered)
	if !ed25519.Verify(pub, msg.Bytes(), sig) {
		t.Fatalf("ed25519 signature failed verification")
	}
}

// TestTronSignRecover verifies the secp256k1 signature over sha256(rawData)
// recovers to the account's address.
func TestTronSignRecover(t *testing.T) {
	tr := tron{}

	acct, err := tr.CreateAccount(fieldData(tr.CreateFields(), map[string]interface{}{
		"privateKey": "b0c10be51b2ec81ac260bd5a2a80ccdcf7d7c9efcd6c3d3e5b1eaa3e8baf23b1",
	}))
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	rawData := bytes.Repeat([]byte{0xab}, 42)
	signed, err := tr.Sign(acct, fieldData(tr.SignFields(), map[string]interface{}{
		"rawDataHex": hex.EncodeToString(rawData),
	}))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	txBytes, err := hex.DecodeString(signed.RawTx)
	if err != nil {
		t.Fatalf("decode signed tx: %v", err)
	}
	// Expect field 1 (raw_data) tag 0x0a + varint length 0x2a (42), then rawData.
	assert.Equal(t, byte(0x0a), txBytes[0])
	assert.Equal(t, byte(0x2a), txBytes[1])
	assert.Equal(t, rawData, txBytes[2:2+42])

	// Then field 2 (signature) tag 0x12 + length 0x41 (65), then 65-byte sig.
	sigStart := 2 + 42
	assert.Equal(t, byte(0x12), txBytes[sigStart])
	assert.Equal(t, byte(0x41), txBytes[sigStart+1])
	sig := txBytes[sigStart+2 : sigStart+2+65]

	// Recover the pubkey from sha256(rawData) + sig, then derive the tron address.
	hashed := sha256.Sum256(rawData)
	recoveredPub, err := crypto.SigToPub(hashed[:], sig)
	if err != nil {
		t.Fatalf("SigToPub: %v", err)
	}
	assert.Equal(t, acct.Address, tronAddressFromPublicKey(recoveredPub))
}

// TestUnknownChain ensures Lookup rejects chains not in the registry.
func TestUnknownChain(t *testing.T) {
	if _, err := Lookup("dogecoin"); err == nil {
		t.Fatalf("expected error for unknown chain")
	}
}

// TestChainRegex returns a pattern containing all registered chains.
func TestChainRegex(t *testing.T) {
	re := ChainRegex()
	for _, name := range []string{"ethereum", "bitcoin", "solana", "tron"} {
		if !bytes.Contains([]byte(re), []byte(name)) {
			t.Fatalf("ChainRegex() missing %q: %s", name, re)
		}
	}
}
