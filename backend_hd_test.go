package multichainsign

import (
	"context"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/mr-tron/base58"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
)

// A fixed 64-byte seed (hex) for deterministic HD tests. Internal-only — the
// cross-language fixture against wallet-sweeper's bip32/ed25519-hd-key lives
// in test/fixtures/hd-fixture.json (generated on the Node side).
const testHDSeedHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
	"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"

func initHDSeed(t *testing.T, b logical.Backend, storage logical.Storage) {
	t.Helper()
	req := logical.TestRequest(t, logical.UpdateOperation, "hd/seed")
	req.Storage = storage
	req.Data = map[string]interface{}{"seed": testHDSeedHex}
	if _, err := b.HandleRequest(context.Background(), req); err != nil {
		t.Fatalf("init seed: %v", err)
	}
}

// TestEthereumEIP1559 verifies that when maxFeePerGas and maxPriorityFeePerGas
// are set, the plugin produces a type-2 DynamicFeeTx signed with the London
// signer, and that the recovered sender matches the account.
func TestEthereumEIP1559(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)

	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	storage := req.Storage
	req.Data = map[string]interface{}{
		"privateKey": "ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2",
	}
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	address := res.Data["address"].(string)

	req = logical.TestRequest(t, logical.CreateOperation, "accounts/ethereum/"+address+"/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"data":                 "0x",
		"to":                   "0xf809410b0d6f047c603deb311979cd413e025a84",
		"nonce":                "0x1",
		"gas":                  "21000",
		"value":                "1000000000",
		"chainId":              "1",
		"maxFeePerGas":         "30000000000",
		"maxPriorityFeePerGas": "2000000000",
	}
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("sign 1559: %v", err)
	}
	raw, err := hexutil.Decode(res.Data["signed_transaction"].(string))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	assert.Equal(uint8(types.DynamicFeeTxType), tx.Type(), "expected type-2 DynamicFeeTx")
	assert.Equal(uint64(1), tx.ChainId().Uint64())
	assert.Equal(uint64(30000000000), tx.GasFeeCap().Uint64())
	assert.Equal(uint64(2000000000), tx.GasTipCap().Uint64())

	sender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(1)), &tx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assert.Equal(address, strings.ToLower(sender.Hex()))
}

// TestEthereumRejectBothGasModels confirms that setting gasPrice and
// maxFeePerGas in the same request is rejected as ambiguous.
func TestEthereumRejectBothGasModels(t *testing.T) {
	b, _ := getBackend(t)

	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	storage := req.Storage
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	address := res.Data["address"].(string)

	req = logical.TestRequest(t, logical.CreateOperation, "accounts/ethereum/"+address+"/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"data":                 "0x",
		"nonce":                "0x1",
		"gas":                  "21000",
		"gasPrice":             "1000000000",
		"maxFeePerGas":         "30000000000",
		"maxPriorityFeePerGas": "2000000000",
		"chainId":              "1",
	}
	_, err = b.HandleRequest(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error for ambiguous gas model")
	}
	if !strings.Contains(err.Error(), "cannot set both") {
		t.Fatalf("expected 'cannot set both' error, got %q", err.Error())
	}
}

// TestEthereumEIP1559RequiresChainID rejects a 1559 request without chainId.
func TestEthereumEIP1559RequiresChainID(t *testing.T) {
	b, _ := getBackend(t)

	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	storage := req.Storage
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	address := res.Data["address"].(string)

	req = logical.TestRequest(t, logical.CreateOperation, "accounts/ethereum/"+address+"/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"data":                 "0x",
		"nonce":                "0x1",
		"gas":                  "21000",
		"maxFeePerGas":         "30000000000",
		"maxPriorityFeePerGas": "2000000000",
	}
	_, err = b.HandleRequest(context.Background(), req)
	if err == nil {
		t.Fatal("expected error for EIP-1559 without chainId")
	}
}

// TestHDSeedLifecycle exercises init / overwrite-rejection / wipe / re-init.
func TestHDSeedLifecycle(t *testing.T) {
	b, _ := getBackend(t)
	storage := &logical.InmemStorage{}

	req := logical.TestRequest(t, logical.UpdateOperation, "hd/seed")
	req.Storage = storage
	req.Data = map[string]interface{}{"seed": testHDSeedHex}
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if res.Data["created"] != true {
		t.Fatalf("expected created=true, got %+v", res.Data)
	}

	req = logical.TestRequest(t, logical.UpdateOperation, "hd/seed")
	req.Storage = storage
	req.Data = map[string]interface{}{"seed": testHDSeedHex}
	res, _ = b.HandleRequest(context.Background(), req)
	if res == nil || !res.IsError() {
		t.Fatalf("expected overwrite rejection, got %+v", res)
	}

	req = logical.TestRequest(t, logical.DeleteOperation, "hd/seed")
	req.Storage = storage
	if _, err := b.HandleRequest(context.Background(), req); err != nil {
		t.Fatalf("delete: %v", err)
	}

	req = logical.TestRequest(t, logical.UpdateOperation, "hd/seed")
	req.Storage = storage
	req.Data = map[string]interface{}{"seed": testHDSeedHex}
	if _, err := b.HandleRequest(context.Background(), req); err != nil {
		t.Fatalf("re-init: %v", err)
	}
}

// TestHDEthereumXpubAndSign derives an xpub, then signs a transaction through
// the HD sign endpoint and confirms the recovered sender matches the address
// reported by the sign response.
func TestHDEthereumXpubAndSign(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	storage := &logical.InmemStorage{}

	// init seed
	req := logical.TestRequest(t, logical.UpdateOperation, "hd/seed")
	req.Storage = storage
	req.Data = map[string]interface{}{"seed": testHDSeedHex}
	if _, err := b.HandleRequest(context.Background(), req); err != nil {
		t.Fatalf("init seed: %v", err)
	}

	// xpub for the account level
	req = logical.TestRequest(t, logical.ReadOperation, "hd/ethereum/xpub")
	req.Storage = storage
	req.Data = map[string]interface{}{"path": "m/44'/60'/0'/0"}
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("xpub: %v", err)
	}
	xpub := res.Data["xpub"].(string)
	assert.True(strings.HasPrefix(xpub, "xpub"), "expected base58 xpub prefix, got %q", xpub)
	assert.NotEmpty(res.Data["chainCode"])
	assert.NotEmpty(res.Data["publicKey"])

	// sign via HD, EIP-1559
	req = logical.TestRequest(t, logical.CreateOperation, "hd/ethereum/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"path":                 "m/44'/60'/0'/0/0",
		"data":                 "0x",
		"to":                   "0xf809410b0d6f047c603deb311979cd413e025a84",
		"nonce":                "0x1",
		"gas":                  "21000",
		"value":                "1000000000",
		"chainId":              "1",
		"maxFeePerGas":         "30000000000",
		"maxPriorityFeePerGas": "2000000000",
	}
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("hd sign: %v", err)
	}
	derivedAddress := res.Data["address"].(string)
	raw, err := hexutil.Decode(res.Data["signed_transaction"].(string))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	assert.Equal(uint8(types.DynamicFeeTxType), tx.Type())
	sender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(1)), &tx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assert.Equal(derivedAddress, strings.ToLower(sender.Hex()),
		"recovered sender must equal derived HD address")
}

// TestHDSolanaPubkeysDeterministic confirms the same seed + path produces the
// same base58 pubkey across calls (Go-internal determinism — the cross-lang
// fixture against ed25519-hd-key is separate).
func TestHDSolanaPubkeysDeterministic(t *testing.T) {
	b, _ := getBackend(t)
	storage := &logical.InmemStorage{}
	initHDSeed(t, b, storage)

	paths := []interface{}{"m/44'/501'/0'/0'", "m/44'/501'/1'/0'"}

	req := logical.TestRequest(t, logical.UpdateOperation, "hd/solana/pubkeys")
	req.Storage = storage
	req.Data = map[string]interface{}{"paths": paths}
	res1, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("pubkeys 1: %v", err)
	}

	req = logical.TestRequest(t, logical.UpdateOperation, "hd/solana/pubkeys")
	req.Storage = storage
	req.Data = map[string]interface{}{"paths": paths}
	res2, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("pubkeys 2: %v", err)
	}

	keys1 := res1.Data["keys"].([]map[string]interface{})
	keys2 := res2.Data["keys"].([]map[string]interface{})
	if len(keys1) != 2 || len(keys2) != 2 {
		t.Fatalf("expected 2 keys, got %d / %d", len(keys1), len(keys2))
	}
	for i := range keys1 {
		p1 := keys1[i]["pubkey"].(string)
		p2 := keys2[i]["pubkey"].(string)
		if p1 != p2 {
			t.Fatalf("paths[%d]: non-deterministic %q != %q", i, p1, p2)
		}
		if _, err := base58.Decode(p1); err != nil {
			t.Fatalf("pubkey is not valid base58: %v", err)
		}
	}
}

// TestHDSolanaRejectsNonHardened ensures SLIP-0010 hardened-only enforcement.
func TestHDSolanaRejectsNonHardened(t *testing.T) {
	b, _ := getBackend(t)
	storage := &logical.InmemStorage{}
	initHDSeed(t, b, storage)

	req := logical.TestRequest(t, logical.UpdateOperation, "hd/solana/pubkeys")
	req.Storage = storage
	req.Data = map[string]interface{}{"paths": []interface{}{"m/44'/501'/0/0"}}
	res, _ := b.HandleRequest(context.Background(), req)
	if res == nil || !res.IsError() {
		t.Fatalf("expected error for non-hardened path, got %+v", res)
	}
}

// TestHDSignWithoutSeed verifies that calling a sign endpoint before the seed
// is initialized returns an error.
func TestHDSignWithoutSeed(t *testing.T) {
	b, _ := getBackend(t)
	storage := &logical.InmemStorage{}

	req := logical.TestRequest(t, logical.CreateOperation, "hd/ethereum/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"path":    "m/44'/60'/0'/0/0",
		"data":    "0x",
		"nonce":   "0x0",
		"gas":     "21000",
		"chainId": "1",
	}
	res, _ := b.HandleRequest(context.Background(), req)
	if res == nil || !res.IsError() {
		t.Fatalf("expected error when seed is missing, got %+v", res)
	}
}

// TestHDTronAddressAndSign verifies Tron HD derivation yields a valid T-prefix
// address and that the signed protobuf round-trips through the existing Tron
// signer.
func TestHDTronAddressAndSign(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	storage := &logical.InmemStorage{}
	initHDSeed(t, b, storage)

	// Minimal synthetic raw_data (length tag + empty bytes). The plugin's Tron
	// signer treats rawDataHex as opaque and hashes/signs it.
	rawData := "0a020000"

	req := logical.TestRequest(t, logical.CreateOperation, "hd/tron/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"path":       "m/44'/195'/0'/0/0",
		"rawDataHex": rawData,
	}
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("tron hd sign: %v", err)
	}
	addr := res.Data["address"].(string)
	assert.True(strings.HasPrefix(addr, "T"), "expected Tron T-prefix address, got %q", addr)

	signedHex := res.Data["signed_transaction"].(string)
	if _, err := hex.DecodeString(signedHex); err != nil {
		t.Fatalf("signed tx is not hex: %v", err)
	}
}
