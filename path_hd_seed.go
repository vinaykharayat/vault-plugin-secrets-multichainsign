package multichainsign

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const hdSeedStorageKey = "hd/seed"

type hdSeed struct {
	Seed      []byte    `json:"seed"`
	CreatedAt time.Time `json:"created_at"`
	Version   int       `json:"version"`
}

func (b *backend) pathHDSeed() *framework.Path {
	return &framework.Path{
		Pattern: "hd/seed",

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefix,
			OperationSuffix: "hd-seed",
		},

		Fields: map[string]*framework.FieldSchema{
			"seed": {
				Type:        framework.TypeString,
				Description: "Hex-encoded master seed, 16-64 bytes. If empty, a 64-byte random seed is generated.",
				Default:     "",
			},
		},

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.initHDSeed},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.wipeHDSeed},
		},

		HelpSynopsis: "Initialize or wipe the HD master seed.",
		HelpDescription: `
    POST   - install the master seed used by the hd/* derivation endpoints. The
             seed is seal-wrapped and is never returned. Refuses to overwrite an
             existing seed; DELETE first.
    DELETE - wipe the master seed (irreversible; admin-only).
    `,
	}
}

func (b *backend) initHDSeed(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	existing, err := req.Storage.Get(ctx, hdSeedStorageKey)
	if err != nil {
		b.Logger().Error("Failed to read existing HD seed", "error", err)
		return nil, fmt.Errorf("failed to read existing HD seed")
	}
	if existing != nil {
		return logical.ErrorResponse("HD seed already exists; DELETE it before installing a new one"), nil
	}

	input := strings.TrimPrefix(strings.TrimSpace(data.Get("seed").(string)), "0x")
	var seed []byte
	if input == "" {
		seed = make([]byte, 64)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
	} else {
		seed, err = hex.DecodeString(input)
		if err != nil {
			return logical.ErrorResponse("seed must be hex-encoded"), nil
		}
		if len(seed) < 16 || len(seed) > 64 {
			return logical.ErrorResponse("seed must decode to between 16 and 64 bytes"), nil
		}
	}

	rec := &hdSeed{Seed: seed, CreatedAt: time.Now().UTC(), Version: 1}
	entry, err := logical.StorageEntryJSON(hdSeedStorageKey, rec)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		b.Logger().Error("Failed to store HD seed", "error", err)
		return nil, fmt.Errorf("failed to store HD seed")
	}

	seedBytes := len(seed)
	for i := range seed {
		seed[i] = 0
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"created":    true,
			"seed_bytes": seedBytes,
		},
	}, nil
}

func (b *backend) wipeHDSeed(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	if err := req.Storage.Delete(ctx, hdSeedStorageKey); err != nil {
		b.Logger().Error("Failed to delete HD seed", "error", err)
		return nil, fmt.Errorf("failed to delete HD seed")
	}
	return nil, nil
}

// loadHDSeed returns the stored master seed bytes, or an error if no seed has
// been installed. Callers must zero the returned slice after use.
func (b *backend) loadHDSeed(ctx context.Context, req *logical.Request) ([]byte, error) {
	entry, err := req.Storage.Get(ctx, hdSeedStorageKey)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, fmt.Errorf("HD seed has not been initialized; POST hd/seed first")
	}
	var rec hdSeed
	if err := entry.DecodeJSON(&rec); err != nil {
		return nil, err
	}
	return rec.Seed, nil
}
