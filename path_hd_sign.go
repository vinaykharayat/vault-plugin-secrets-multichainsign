package multichainsign

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/mr-tron/base58"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/vinay/openbao-plugin-secrets-multichainsign/chains"
)

func (b *backend) pathHDSign() *framework.Path {
	return &framework.Path{
		Pattern: "hd/" + chains.ChainRegex() + "/sign",

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "hd-sign",
		},

		Fields: mergeFields(
			map[string]*framework.FieldSchema{
				"chain": {Type: framework.TypeString, Description: "Chain name: ethereum, bitcoin, solana, or tron."},
				"path": {
					Type:        framework.TypeString,
					Description: "BIP-32 derivation path, e.g. m/44'/60'/0'/0/0.",
				},
				"network": {
					Type:        framework.TypeString,
					Description: "(bitcoin-only) mainnet | testnet | regtest. Default mainnet.",
					Default:     "mainnet",
				},
				"addressType": {
					Type:        framework.TypeString,
					Description: "(bitcoin-only) p2wpkh | p2pkh. Default p2wpkh.",
					Default:     "p2wpkh",
				},
			},
			allSignFields(),
		),

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.signHD},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.signHD},
		},

		HelpSynopsis: "Derive a key from the master seed at a BIP-32 path and sign a transaction.",
		HelpDescription: `
    POST hd/{chain}/sign — derive a private key from the stored master seed at
    the given BIP-32 path, build the chain-specific transaction from the same
    fields accepted by accounts/{chain}/{address}/sign, sign it, and zero the
    key in memory. The path is the only auth material — the derived key is
    never stored.
    `,
	}
}

func (b *backend) signHD(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	chainName := data.Get("chain").(string)
	path := data.Get("path").(string)
	if path == "" {
		return logical.ErrorResponse("path is required"), nil
	}

	signer, err := chains.Lookup(chainName)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	seed, err := b.loadHDSeed(ctx, req)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	defer zeroSlice(seed)

	acct, err := b.hdEphemeralAccount(signer.Type(), seed, path, data)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	out, err := signer.Sign(acct, data)
	if err != nil {
		b.Logger().Error("HD sign failed", "chain", chainName, "error", err)
		return nil, err
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"chain":              string(acct.Chain),
			"path":               path,
			"address":            acct.Address,
			"transaction_hash":   out.TxID,
			"signed_transaction": out.RawTx,
			"encoding":           out.Encoding,
		},
	}, nil
}

func (b *backend) hdEphemeralAccount(chain chains.ChainType, seed []byte, path string, data *framework.FieldData) (*chains.Account, error) {
	switch chain {
	case chains.ChainEthereum:
		ext, err := chains.DeriveSecp256k1(seed, path)
		if err != nil {
			return nil, err
		}
		privHex, address, err := chains.ExtKeyToETH(ext)
		if err != nil {
			return nil, err
		}
		return &chains.Account{Chain: chain, Address: address, PrivateKey: privHex}, nil

	case chains.ChainBitcoin:
		network := strings.ToLower(data.Get("network").(string))
		addressType := strings.ToLower(data.Get("addressType").(string))
		if addressType == "" {
			addressType = "p2wpkh"
		}
		ext, err := chains.DeriveSecp256k1(seed, path)
		if err != nil {
			return nil, err
		}
		privHex, address, err := chains.ExtKeyToBTC(ext, network, addressType)
		if err != nil {
			return nil, err
		}
		return &chains.Account{
			Chain:      chain,
			Address:    address,
			PrivateKey: privHex,
			Extras:     map[string]string{"network": network, "addressType": addressType},
		}, nil

	case chains.ChainTron:
		ext, err := chains.DeriveSecp256k1(seed, path)
		if err != nil {
			return nil, err
		}
		privHex, address, err := chains.ExtKeyToTron(ext)
		if err != nil {
			return nil, err
		}
		return &chains.Account{Chain: chain, Address: address, PrivateKey: privHex}, nil

	case chains.ChainSolana:
		derived, err := chains.DeriveEd25519(seed, path)
		if err != nil {
			return nil, err
		}
		defer zeroSlice(derived)
		priv := ed25519.NewKeyFromSeed(derived)
		pub := []byte(priv.Public().(ed25519.PublicKey))
		// chains/solana.go Sign() decodes acct.PrivateKey as a 32-byte seed hex.
		return &chains.Account{
			Chain:      chain,
			Address:    base58.Encode(pub),
			PrivateKey: hex.EncodeToString(derived),
		}, nil
	}
	return nil, fmt.Errorf("unsupported chain for HD sign: %s", chain)
}
