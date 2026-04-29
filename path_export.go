package multichainsign

import (
	"context"
	"fmt"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/vinay/openbao-plugin-secrets-multichainsign/chains"
)

func (b *backend) pathExport() *framework.Path {
	return &framework.Path{
		Pattern: "export/accounts/" + chains.ChainRegex() + "/" + framework.GenericNameRegex("name"),

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "export-account",
		},

		Fields: map[string]*framework.FieldSchema{
			"chain": {Type: framework.TypeString},
			"name":  {Type: framework.TypeString, Description: "Account address."},
		},

		ExistenceCheck: b.pathExistenceCheck,

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.exportAccount},
		},

		HelpSynopsis: "Export an account including its private key.",
		HelpDescription: `
    GET - return the account's chain, address, public key, and private key.
    Restrict this path via OpenBao policies.
    `,
	}
}

func (b *backend) exportAccount(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	chainName := data.Get("chain").(string)
	address := data.Get("name").(string)

	signer, err := chains.Lookup(chainName)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	acct, err := b.retrieveAccount(ctx, req, signer, address)
	if err != nil {
		return nil, err
	}
	if acct == nil {
		return nil, fmt.Errorf("Account does not exist")
	}

	resp := &logical.Response{
		Data: map[string]interface{}{
			"chain":      string(acct.Chain),
			"address":    acct.Address,
			"publicKey":  acct.PublicKey,
			"privateKey": acct.PrivateKey,
		},
	}
	if len(acct.Extras) > 0 {
		resp.Data["extras"] = acct.Extras
	}
	return resp, nil
}
