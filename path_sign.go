package multichainsign

import (
	"context"
	"fmt"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/vinay/openbao-plugin-secrets-multichainsign/chains"
)

func (b *backend) pathSign() *framework.Path {
	return &framework.Path{
		Pattern: "accounts/" + chains.ChainRegex() + "/" + framework.GenericNameRegex("name") + "/sign",

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "sign-transaction",
		},

		Fields: mergeFields(
			map[string]*framework.FieldSchema{
				"chain": {Type: framework.TypeString},
				"name":  {Type: framework.TypeString, Description: "Signing account address."},
			},
			allSignFields(),
		),

		ExistenceCheck: b.pathExistenceCheck,

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.signTx},
		},

		HelpSynopsis: "Sign a transaction using the stored private key.",
		HelpDescription: `
    Construct and sign a chain-specific transaction. The accepted fields depend
    on the chain — see each chain's SignFields documentation. The response
    contains the transaction hash / id, the broadcast-ready signed bytes, and
    the encoding (hex, base64, or base58).
    `,
	}
}

func (b *backend) signTx(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	chainName := data.Get("chain").(string)
	from := data.Get("name").(string)

	signer, err := chains.Lookup(chainName)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	acct, err := b.retrieveAccount(ctx, req, signer, from)
	if err != nil {
		b.Logger().Error("Failed to retrieve signing account", "chain", chainName, "address", from, "error", err)
		return nil, fmt.Errorf("Error retrieving signing account %s", from)
	}
	if acct == nil {
		return nil, fmt.Errorf("Signing account %s does not exist", from)
	}

	out, err := signer.Sign(acct, data)
	if err != nil {
		b.Logger().Error("Failed to sign transaction", "chain", chainName, "error", err)
		return nil, err
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"chain":              string(acct.Chain),
			"transaction_hash":   out.TxID,
			"signed_transaction": out.RawTx,
			"encoding":           out.Encoding,
		},
	}, nil
}
