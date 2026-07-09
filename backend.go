package multichainsign

import (
	"context"
	"fmt"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const operationPrefix = "multichainsign"

const pluginVersion = "v1.0.0"

func (b *backend) PluginVersion() logical.PluginVersion {
	return logical.PluginVersion{Version: pluginVersion}
}

// Factory builds the secrets-engine backend. Called by OpenBao via plugin.ServeMultiplex.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := Backend()
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func Backend() *backend {
	var b backend
	b.Backend = &framework.Backend{
		Help: strings.TrimSpace(backendHelp),

		PathsSpecial: &logical.Paths{
			// accounts/ matches the deeper accounts/{chain}/{address} hierarchy too.
			// hd/seed is the single storage key for the HD master seed.
			SealWrapStorage: []string{
				"accounts/",
				"hd/seed",
			},
		},

		Paths: []*framework.Path{
			b.pathListAccounts(),
			b.pathAccounts(),
			b.pathSign(),
			b.pathHDSeed(),
			b.pathHDXpub(),
			b.pathHDSolanaPubkeys(),
			b.pathHDSign(),
		},

		Secrets:     []*framework.Secret{},
		BackendType: logical.TypeLogical,
	}
	return &b
}

type backend struct {
	*framework.Backend
}

func (b *backend) pathExistenceCheck(ctx context.Context, req *logical.Request, data *framework.FieldData) (bool, error) {
	out, err := req.Storage.Get(ctx, req.Path)
	if err != nil {
		b.Logger().Error("Path existence check failed", "error", err)
		return false, fmt.Errorf("existence check failed: %v", err)
	}
	return out != nil, nil
}

const backendHelp = `
The multichainsign secrets engine manages accounts and signs transactions for
Ethereum, Bitcoin, Solana, and Tron.

Accounts are stored per-chain under accounts/{chain}/{address}, encrypted via
OpenBao's seal wrapping. The plugin supports generating new keypairs on the
appropriate curve (secp256k1 for ETH/BTC/TRX, ed25519 for SOL), importing
existing keys, listing and reading accounts, and producing broadcast-ready
signed transactions. Private keys never leave the plugin: like an HSM, there
is no endpoint that returns key material.

A parallel HD derivation subtree under hd/ derives keys from a single
seal-wrapped master seed at caller-supplied BIP-32 paths (SLIP-0010 for
Solana). Endpoints: POST/DELETE hd/seed, GET hd/{chain}/xpub,
POST hd/solana/pubkeys, POST hd/{chain}/sign.
`
