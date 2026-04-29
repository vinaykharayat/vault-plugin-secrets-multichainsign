package multichainsign

import (
	"context"
	"fmt"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/vinay/openbao-plugin-secrets-multichainsign/chains"
)

func (b *backend) pathListAccounts() *framework.Path {
	return &framework.Path{
		Pattern: "accounts/" + chains.ChainRegex() + "/?$",

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "accounts",
		},

		Fields: mergeFields(
			map[string]*framework.FieldSchema{
				"chain": {
					Type:        framework.TypeString,
					Description: "Chain name: ethereum, bitcoin, solana, or tron.",
				},
			},
			allCreateFields(),
		),

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation:   &framework.PathOperation{Callback: b.listAccounts},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.createAccount},
		},

		HelpSynopsis: "List all accounts on a chain or create a new one.",
		HelpDescription: `
    LIST - list all accounts for the given chain
    POST - create a new account (or import a private key) on the given chain
    `,
	}
}

func (b *backend) pathAccounts() *framework.Path {
	return &framework.Path{
		Pattern: "accounts/" + chains.ChainRegex() + "/" + framework.GenericNameRegex("name"),

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "account",
		},

		Fields: map[string]*framework.FieldSchema{
			"chain": {Type: framework.TypeString},
			"name":  {Type: framework.TypeString, Description: "Account address on the chain."},
		},

		ExistenceCheck: b.pathExistenceCheck,

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.readAccount},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.deleteAccount},
		},

		HelpSynopsis: "Read or delete an account by address.",
		HelpDescription: `
    GET    - return the account's chain and address (no private key)
    DELETE - delete the account
    `,
	}
}

func mergeFields(maps ...map[string]*framework.FieldSchema) map[string]*framework.FieldSchema {
	out := map[string]*framework.FieldSchema{}
	for _, m := range maps {
		for k, v := range m {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

func allCreateFields() map[string]*framework.FieldSchema {
	out := map[string]*framework.FieldSchema{}
	for _, s := range chains.All() {
		for k, v := range s.CreateFields() {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

func allSignFields() map[string]*framework.FieldSchema {
	out := map[string]*framework.FieldSchema{}
	for _, s := range chains.All() {
		for k, v := range s.SignFields() {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

func (b *backend) listAccounts(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	chainName := strings.ToLower(data.Get("chain").(string))
	prefix := fmt.Sprintf("accounts/%s/", chainName)
	vals, err := req.Storage.List(ctx, prefix)
	if err != nil {
		b.Logger().Error("Failed to list accounts", "chain", chainName, "error", err)
		return nil, err
	}
	return logical.ListResponse(vals), nil
}

func (b *backend) createAccount(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	chainName := data.Get("chain").(string)
	signer, err := chains.Lookup(chainName)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	acct, err := signer.CreateAccount(data)
	if err != nil {
		return nil, err
	}

	entry, err := logical.StorageEntryJSON(storagePath(acct.Chain, acct.Address), acct)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		b.Logger().Error("Failed to save account", "chain", chainName, "error", err)
		return nil, err
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"chain":   string(acct.Chain),
			"address": acct.Address,
		},
	}, nil
}

func (b *backend) readAccount(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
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

	return &logical.Response{
		Data: map[string]interface{}{
			"chain":   string(acct.Chain),
			"address": acct.Address,
		},
	}, nil
}

func (b *backend) deleteAccount(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	chainName := data.Get("chain").(string)
	address := data.Get("name").(string)

	signer, err := chains.Lookup(chainName)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	acct, err := b.retrieveAccount(ctx, req, signer, address)
	if err != nil {
		b.Logger().Error("Failed to retrieve account for delete", "chain", chainName, "address", address, "error", err)
		return nil, err
	}
	if acct == nil {
		return nil, nil
	}
	if err := req.Storage.Delete(ctx, storagePath(acct.Chain, acct.Address)); err != nil {
		b.Logger().Error("Failed to delete account", "chain", chainName, "address", address, "error", err)
		return nil, err
	}
	return nil, nil
}
