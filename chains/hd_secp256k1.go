package chains

import (
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/sha3"
)

// DeriveSecp256k1 walks a BIP-32 path from a master seed and returns the
// extended key at that path. The xpub version bytes are pinned to mainnet so
// serialized xpub strings are stable across chains; the underlying scalar and
// chain code are chain-agnostic.
func DeriveSecp256k1(seed []byte, path string) (*hdkeychain.ExtendedKey, error) {
	indices, hardened, err := ParsePath(path)
	if err != nil {
		return nil, err
	}
	master, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return nil, err
	}
	k := master
	for i, idx := range indices {
		child := idx
		if hardened[i] {
			child += 0x80000000
		}
		next, err := k.Derive(child)
		if err != nil {
			return nil, fmt.Errorf("derivation failed at segment %d: %w", i, err)
		}
		k = next
	}
	return k, nil
}

// ExtKeyToETH returns the Ethereum 0x-address and hex-encoded 32-byte private
// key for the given extended key.
func ExtKeyToETH(k *hdkeychain.ExtendedKey) (privHex string, address string, err error) {
	ecPriv, err := k.ECPrivKey()
	if err != nil {
		return "", "", err
	}
	privBytes := ecPriv.Serialize()
	defer zeroBytes(privBytes)

	ecdsaPriv, err := crypto.ToECDSA(privBytes)
	if err != nil {
		return "", "", err
	}
	defer zeroECDSA(ecdsaPriv)

	pub := ecdsaPriv.Public().(*ecdsa.PublicKey)
	pubBytes := crypto.FromECDSAPub(pub) // 65 bytes 0x04 || X || Y
	h := sha3.NewLegacyKeccak256()
	h.Write(pubBytes[1:])
	addrBytes := h.Sum(nil)[12:]
	address = "0x" + hex.EncodeToString(addrBytes)
	return hex.EncodeToString(privBytes), address, nil
}

// ExtKeyToBTC returns the Bitcoin address (of the requested type on the
// requested network) and hex-encoded 32-byte private key for the given
// extended key.
func ExtKeyToBTC(k *hdkeychain.ExtendedKey, network, addressType string) (privHex string, address string, err error) {
	params, err := btcParams(network)
	if err != nil {
		return "", "", err
	}
	if addressType == "" {
		addressType = "p2wpkh"
	}

	ecPriv, err := k.ECPrivKey()
	if err != nil {
		return "", "", err
	}
	privBytes := ecPriv.Serialize()
	defer zeroBytes(privBytes)

	pub := ecPriv.PubKey().SerializeCompressed()
	pubHash := btcutil.Hash160(pub)
	switch addressType {
	case "p2wpkh":
		addr, err := btcutil.NewAddressWitnessPubKeyHash(pubHash, params)
		if err != nil {
			return "", "", err
		}
		address = addr.EncodeAddress()
	case "p2pkh":
		addr, err := btcutil.NewAddressPubKeyHash(pubHash, params)
		if err != nil {
			return "", "", err
		}
		address = addr.EncodeAddress()
	default:
		return "", "", fmt.Errorf("unsupported bitcoin addressType %q", addressType)
	}
	return hex.EncodeToString(privBytes), address, nil
}

// ExtKeyToTron returns the Tron base58check address and hex-encoded 32-byte
// private key for the given extended key.
func ExtKeyToTron(k *hdkeychain.ExtendedKey) (privHex string, address string, err error) {
	ecPriv, err := k.ECPrivKey()
	if err != nil {
		return "", "", err
	}
	privBytes := ecPriv.Serialize()
	defer zeroBytes(privBytes)

	ecdsaPriv, err := crypto.ToECDSA(privBytes)
	if err != nil {
		return "", "", err
	}
	defer zeroECDSA(ecdsaPriv)

	pub := ecdsaPriv.Public().(*ecdsa.PublicKey)
	address = tronAddressFromPublicKey(pub)
	return hex.EncodeToString(privBytes), address, nil
}

// XpubInfo is the serialized form of an extended key returned by the
// hd/{chain}/xpub endpoint.
type XpubInfo struct {
	Xpub        string
	ChainCode   string
	PublicKey   string
	Fingerprint string
}

// NeuterExtKey strips private material and returns the xpub-plus-metadata
// bundle. Fingerprint is the hash160(pubkey)[:4] of the current key, not the
// parent — callers who need the BIP-32 parent fingerprint use the Xpub string.
func NeuterExtKey(k *hdkeychain.ExtendedKey) (*XpubInfo, error) {
	pubExt, err := k.Neuter()
	if err != nil {
		return nil, err
	}
	pub, err := k.ECPubKey()
	if err != nil {
		return nil, err
	}
	compressed := pub.SerializeCompressed()
	return &XpubInfo{
		Xpub:        pubExt.String(),
		ChainCode:   hex.EncodeToString(k.ChainCode()),
		PublicKey:   hex.EncodeToString(compressed),
		Fingerprint: hex.EncodeToString(btcutil.Hash160(compressed)[:4]),
	}, nil
}
