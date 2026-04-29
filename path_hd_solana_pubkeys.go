package multichainsign

import (
	"context"
	"crypto/ed25519"
	"fmt"

	"github.com/mr-tron/base58"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/vinay/openbao-plugin-secrets-multichainsign/chains"
)

func (b *backend) pathHDSolanaPubkeys() *framework.Path {
	return &framework.Path{
		Pattern: "hd/solana/pubkeys",

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "hd-solana-pubkeys",
		},

		Fields: map[string]*framework.FieldSchema{
			"paths": {
				Type:        framework.TypeSlice,
				Description: "Array of SLIP-0010 hardened paths, e.g. [\"m/44'/501'/0'/0'\"].",
			},
		},

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.solanaPubkeys},
		},

		HelpSynopsis: "Batch-derive Solana pubkeys from HD paths.",
		HelpDescription: `
    POST hd/solana/pubkeys {paths: [...]} — SLIP-0010 ed25519 derivation.
    Every path segment must be hardened (ed25519 requires it). Returns base58
    pubkeys in the same order as the input paths.
    `,
	}
}

func (b *backend) solanaPubkeys(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	raw, ok := data.GetOk("paths")
	if !ok {
		return logical.ErrorResponse("paths is required"), nil
	}
	arr, ok := raw.([]interface{})
	if !ok {
		return logical.ErrorResponse("paths must be an array of strings"), nil
	}

	seed, err := b.loadHDSeed(ctx, req)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	defer zeroSlice(seed)

	keys := make([]map[string]interface{}, 0, len(arr))
	for i, el := range arr {
		path, ok := el.(string)
		if !ok || path == "" {
			return logical.ErrorResponse(fmt.Sprintf("paths[%d] must be a non-empty string", i)), nil
		}
		derived, err := chains.DeriveEd25519(seed, path)
		if err != nil {
			return logical.ErrorResponse(fmt.Sprintf("paths[%d]: %v", i, err)), nil
		}
		priv := ed25519.NewKeyFromSeed(derived)
		pub := []byte(priv.Public().(ed25519.PublicKey))
		zeroSlice(derived)
		keys = append(keys, map[string]interface{}{
			"path":   path,
			"pubkey": base58.Encode(pub),
		})
	}
	return &logical.Response{
		Data: map[string]interface{}{
			"keys": keys,
		},
	}, nil
}
