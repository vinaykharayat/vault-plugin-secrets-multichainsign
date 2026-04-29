package multichainsign

import (
	"context"
	"fmt"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/vinay/openbao-plugin-secrets-multichainsign/chains"
)

func (b *backend) pathHDXpub() *framework.Path {
	return &framework.Path{
		Pattern: "hd/(?P<chain>bitcoin|ethereum|tron)/xpub",

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "hd-xpub",
		},

		Fields: map[string]*framework.FieldSchema{
			"chain": {
				Type:        framework.TypeString,
				Description: "Chain name: bitcoin, ethereum, or tron. Solana has no xpub concept — use hd/solana/pubkeys instead.",
			},
			"path": {
				Type:        framework.TypeString,
				Description: "BIP-32 derivation path, e.g. m/44'/60'/0'/0.",
			},
		},

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.readHDXpub},
		},

		HelpSynopsis: "Return an xpub/chaincode at a BIP-32 path for secp256k1 chains.",
		HelpDescription: `
    GET hd/{chain}/xpub?path=m/44'/60'/0'/0 — returns the BIP-32 extended
    public key (base58) plus chain code and compressed pubkey hex. Callers
    derive child addresses off-plugin. Solana (ed25519) has no xpub concept;
    use hd/solana/pubkeys to batch-derive pubkeys instead.
    `,
	}
}

func (b *backend) readHDXpub(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	chainName := strings.ToLower(data.Get("chain").(string))
	path := data.Get("path").(string)
	if path == "" {
		return logical.ErrorResponse("path is required"), nil
	}

	seed, err := b.loadHDSeed(ctx, req)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	defer zeroSlice(seed)

	ext, err := chains.DeriveSecp256k1(seed, path)
	if err != nil {
		return logical.ErrorResponse(fmt.Sprintf("derivation failed: %v", err)), nil
	}
	info, err := chains.NeuterExtKey(ext)
	if err != nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]interface{}{
			"chain":       chainName,
			"path":        path,
			"xpub":        info.Xpub,
			"chainCode":   info.ChainCode,
			"publicKey":   info.PublicKey,
			"fingerprint": info.Fingerprint,
		},
	}, nil
}

// zeroSlice wipes a byte slice in-place. Shared helper for HD handlers.
func zeroSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
