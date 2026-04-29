package multichainsign

import (
	"context"
	"fmt"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/vinay/openbao-plugin-secrets-multichainsign/chains"
)

func storagePath(chain chains.ChainType, address string) string {
	return fmt.Sprintf("accounts/%s/%s", chain, address)
}

func (b *backend) retrieveAccount(ctx context.Context, req *logical.Request, signer chains.ChainSigner, address string) (*chains.Account, error) {
	canonical, err := signer.ValidateAddress(address)
	if err != nil {
		b.Logger().Error("Failed to retrieve account: invalid address", "chain", signer.Type(), "address", address, "error", err)
		return nil, err
	}
	entry, err := req.Storage.Get(ctx, storagePath(signer.Type(), canonical))
	if err != nil {
		b.Logger().Error("Failed to retrieve account", "chain", signer.Type(), "address", canonical, "error", err)
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	var acct chains.Account
	if err := entry.DecodeJSON(&acct); err != nil {
		return nil, err
	}
	return &acct, nil
}
