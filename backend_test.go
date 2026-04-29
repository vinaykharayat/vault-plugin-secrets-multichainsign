package multichainsign

import (
	"context"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/helper/logging"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
)

func getBackend(t *testing.T) (logical.Backend, logical.Storage) {
	config := &logical.BackendConfig{
		Logger:      logging.NewVaultLogger(log.Trace),
		System:      &logical.StaticSystemView{},
		StorageView: &logical.InmemStorage{},
		BackendUUID: "test",
	}
	b, err := Factory(context.Background(), config)
	if err != nil {
		t.Fatalf("unable to create backend: %v", err)
	}
	time.Sleep(time.Second)
	return b, config.StorageView
}

// StorageMock mimics failures from the storage layer for negative tests.
type StorageMock struct {
	switches []int
}

func (s StorageMock) List(c context.Context, path string) ([]string, error) {
	if s.switches[0] == 1 {
		return []string{"key1", "key2"}, nil
	}
	return nil, errors.New("Bang for List!")
}

func (s StorageMock) Get(c context.Context, path string) (*logical.StorageEntry, error) {
	if s.switches[1] == 2 {
		var entry logical.StorageEntry
		return &entry, nil
	} else if s.switches[1] == 1 {
		return nil, nil
	}
	return nil, errors.New("Bang for Get!")
}

func (s StorageMock) Put(c context.Context, se *logical.StorageEntry) error {
	return errors.New("Bang for Put!")
}

func (s StorageMock) Delete(c context.Context, path string) error {
	return errors.New("Bang for Delete!")
}

func (s StorageMock) ListPage(c context.Context, prefix string, after string, limit int) ([]string, error) {
	return s.List(c, prefix)
}

func newStorageMock() StorageMock {
	return StorageMock{switches: []int{0, 0, 0, 0}}
}

// TestEthereumFlow exercises the full Ethereum path: create, list, read, sign (Homestead + EIP-155),
// import, export, delete. Mirrors the behavior previously tested on the flat accounts/ path.
func TestEthereumFlow(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)

	// create key1
	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	storage := req.Storage
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	address1 := res.Data["address"].(string)

	// create key2
	req = logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	req.Storage = storage
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	address2 := res.Data["address"].(string)

	// list
	req = logical.TestRequest(t, logical.ListOperation, "accounts/ethereum")
	req.Storage = storage
	resp, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	expected1 := &logical.Response{Data: map[string]interface{}{"keys": []string{address1, address2}}}
	expected2 := &logical.Response{Data: map[string]interface{}{"keys": []string{address2, address1}}}
	if !reflect.DeepEqual(resp, expected1) && !reflect.DeepEqual(resp, expected2) {
		t.Fatalf("bad list response.\n\nexpected: %#v OR %#v\n\nGot: %#v", expected1, expected2, resp)
	}

	// read
	req = logical.TestRequest(t, logical.ReadOperation, "accounts/ethereum/"+address1)
	req.Storage = storage
	resp, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	assert.Equal(address1, resp.Data["address"])
	assert.Equal("ethereum", resp.Data["chain"])

	// sign contract creation TX with Homestead signer (chainId default 0)
	dataToSign := "608060405234801561001057600080fd5b506040516020806101d783398101604052516000556101a3806100346000396000f30060806040526004361061006157"
	req = logical.TestRequest(t, logical.CreateOperation, "accounts/ethereum/"+address1+"/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"data":     dataToSign,
		"gas":      500000,
		"nonce":    "0x2",
		"gasPrice": 0,
	}
	resp, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	signedTx := resp.Data["signed_transaction"].(string)
	signatureBytes, err := hexutil.Decode(signedTx)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(signatureBytes); err != nil {
		t.Fatalf("err: %v", err)
	}
	v, _, _ := tx.RawSignatureValues()
	assert.True(containsBigInt([]*big.Int{big.NewInt(27), big.NewInt(28)}, v), "expected Homestead V=27/28, got %s", v)
	sender, _ := types.Sender(types.HomesteadSigner{}, &tx)
	assert.Equal(address1, strings.ToLower(sender.Hex()))

	// sign with EIP-155 signer
	dataToSign = "60fe47b10000000000000000000000000000000000000000000000000000000000000014"
	req = logical.TestRequest(t, logical.CreateOperation, "accounts/ethereum/"+address2+"/sign")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"data":     dataToSign,
		"to":       "0xf809410b0d6f047c603deb311979cd413e025a84",
		"gas":      50000,
		"nonce":    "0x3",
		"gasPrice": 0,
		"chainId":  12345,
	}
	resp, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	signedTx = resp.Data["signed_transaction"].(string)
	signatureBytes, err = hexutil.Decode(signedTx)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	var tx2 types.Transaction
	if err := tx2.UnmarshalBinary(signatureBytes); err != nil {
		t.Fatalf("err: %v", err)
	}
	v, _, _ = tx2.RawSignatureValues()
	assert.True(containsBigInt([]*big.Int{big.NewInt(24725), big.NewInt(24726)}, v), "expected EIP-155 V=24725/24726, got %s", v)
	sender, _ = types.Sender(types.NewEIP155Signer(big.NewInt(12345)), &tx2)
	assert.Equal(address2, strings.ToLower(sender.Hex()))

	// delete both
	for _, a := range []string{address1, address2} {
		req = logical.TestRequest(t, logical.DeleteOperation, "accounts/ethereum/"+a)
		req.Storage = storage
		if _, err := b.HandleRequest(context.Background(), req); err != nil {
			t.Fatalf("err: %v", err)
		}
	}

	// import a known private key and verify deterministic address
	req = logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"privateKey": "ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2",
	}
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	assert.Equal("0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a", res.Data["address"])

	// import again with 0x prefix — should be idempotent (same address)
	req = logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	req.Storage = storage
	req.Data = map[string]interface{}{
		"privateKey": "0xec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2",
	}
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	assert.Equal("0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a", res.Data["address"])

	// export
	req = logical.TestRequest(t, logical.ReadOperation, "export/accounts/ethereum/0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a")
	req.Storage = storage
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	assert.Equal("ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2", res.Data["privateKey"])
	assert.Equal("ethereum", res.Data["chain"])

	// dedup: listing should have exactly 1 account
	req = logical.TestRequest(t, logical.ListOperation, "accounts/ethereum")
	req.Storage = storage
	resp, _ = b.HandleRequest(context.Background(), req)
	assert.Equal(1, len(resp.Data["keys"].([]string)))
}

// TestBitcoinFlow exercises create + read + export on the Bitcoin path across networks
// and address types. Full transaction signing is exercised in chains/chains_test.go
// where signatures can be verified against the prev output script locally.
func TestBitcoinFlow(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)

	// testnet p2wpkh — expect tb1q prefix
	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/bitcoin")
	storage := req.Storage
	req.Data = map[string]interface{}{"network": "testnet", "addressType": "p2wpkh"}
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	addr := res.Data["address"].(string)
	assert.True(strings.HasPrefix(addr, "tb1q"), "expected testnet P2WPKH bech32 address, got %s", addr)

	// read it back — must return the same canonical address
	req = logical.TestRequest(t, logical.ReadOperation, "accounts/bitcoin/"+addr)
	req.Storage = storage
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	assert.Equal(addr, res.Data["address"])
	assert.Equal("bitcoin", res.Data["chain"])

	// mainnet p2pkh — expect "1" prefix (base58check version byte 0x00)
	req = logical.TestRequest(t, logical.UpdateOperation, "accounts/bitcoin")
	req.Storage = storage
	req.Data = map[string]interface{}{"network": "mainnet", "addressType": "p2pkh"}
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	addr2 := res.Data["address"].(string)
	assert.True(strings.HasPrefix(addr2, "1"), "expected mainnet P2PKH address, got %s", addr2)

	// export the mainnet account — verify private key round-trips via hex and chain is tagged
	req = logical.TestRequest(t, logical.ReadOperation, "export/accounts/bitcoin/"+addr2)
	req.Storage = storage
	res, err = b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	pk := res.Data["privateKey"].(string)
	assert.Equal(64, len(pk), "private key should be 64 hex chars")
	assert.Equal("bitcoin", res.Data["chain"])
}

// TestSolanaCreate verifies create + address format.
func TestSolanaCreate(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)

	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/solana")
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	addr := res.Data["address"].(string)
	// Solana addresses are base58 of a 32-byte key; lengths range 32-44 chars.
	if len(addr) < 32 || len(addr) > 44 {
		t.Fatalf("unexpected solana address length %d: %s", len(addr), addr)
	}
	assert.Equal("solana", res.Data["chain"])
}

// TestTronCreate verifies create + deterministic address from a known private key.
func TestTronCreate(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)

	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/tron")
	req.Data = map[string]interface{}{
		"privateKey": "b0c10be51b2ec81ac260bd5a2a80ccdcf7d7c9efcd6c3d3e5b1eaa3e8baf23b1",
	}
	res, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	addr := res.Data["address"].(string)
	// Tron addresses begin with "T".
	assert.True(strings.HasPrefix(addr, "T"), "expected tron address to start with T, got %s", addr)
	assert.Equal("tron", res.Data["chain"])
}

// TestUnknownChain4xx verifies an unknown chain in the path returns no matching operation.
func TestUnknownChain4xx(t *testing.T) {
	b, _ := getBackend(t)
	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/dogecoin")
	_, err := b.HandleRequest(context.Background(), req)
	if err == nil {
		t.Fatalf("expected error for unknown chain, got nil")
	}
}

// TestListAccountsFailure tests that storage errors bubble up through list.
func TestListAccountsFailure(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	req := logical.TestRequest(t, logical.ListOperation, "accounts/ethereum")
	req.Storage = newStorageMock()
	_, err := b.HandleRequest(context.Background(), req)
	assert.Equal("Bang for List!", err.Error())
}

// TestCreateAccountPutFailure tests that a failing Put returns the storage error.
func TestCreateAccountPutFailure(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	req.Storage = newStorageMock()
	_, err := b.HandleRequest(context.Background(), req)
	assert.Equal("Bang for Put!", err.Error())
}

// TestCreateAccountBadPrivateKey tests malformed input hex is rejected.
func TestCreateAccountBadPrivateKey(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	req := logical.TestRequest(t, logical.UpdateOperation, "accounts/ethereum")
	req.Data = map[string]interface{}{"privateKey": "abc"}
	req.Storage = newStorageMock()
	_, err := b.HandleRequest(context.Background(), req)
	assert.Equal("privateKey must be a 32-byte hexidecimal string", err.Error())
}

// TestReadAccountStorageFailure verifies storage Get errors propagate.
func TestReadAccountStorageFailure(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	req := logical.TestRequest(t, logical.ReadOperation, "accounts/ethereum/0xf809410b0d6f047c603deb311979cd413e025a84")
	req.Storage = newStorageMock()
	_, err := b.HandleRequest(context.Background(), req)
	assert.Equal("Bang for Get!", err.Error())
}

// TestExportAccountMissing verifies nonexistent account returns "Account does not exist".
func TestExportAccountMissing(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	req := logical.TestRequest(t, logical.ReadOperation, "export/accounts/ethereum/0xf809410b0d6f047c603deb311979cd413e025a84")
	sm := newStorageMock()
	sm.switches[1] = 1 // Get returns nil
	req.Storage = sm
	_, err := b.HandleRequest(context.Background(), req)
	assert.Equal("Account does not exist", err.Error())
}

// TestSignNonexistentAccount verifies "does not exist" is returned when storage has no entry.
func TestSignNonexistentAccount(t *testing.T) {
	assert := assert.New(t)
	b, _ := getBackend(t)
	req := logical.TestRequest(t, logical.CreateOperation, "accounts/ethereum/0xf809410b0d6f047c603deb311979cd413e025a84/sign")
	sm := newStorageMock()
	sm.switches[1] = 1
	req.Storage = sm
	req.Data["data"] = "0xabcd"
	_, err := b.HandleRequest(context.Background(), req)
	assert.Equal("Signing account 0xf809410b0d6f047c603deb311979cd413e025a84 does not exist", err.Error())
}

func containsBigInt(arr []*big.Int, value *big.Int) bool {
	for _, a := range arr {
		if a.Cmp(value) == 0 {
			return true
		}
	}
	return false
}
