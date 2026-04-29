package chains

import (
	"fmt"
	"sort"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
)

type ChainType string

const (
	ChainEthereum ChainType = "ethereum"
	ChainBitcoin  ChainType = "bitcoin"
	ChainSolana   ChainType = "solana"
	ChainTron     ChainType = "tron"
)

type Account struct {
	Chain      ChainType         `json:"chain"`
	Address    string            `json:"address"`
	PrivateKey string            `json:"private_key"`
	PublicKey  string            `json:"public_key"`
	Extras     map[string]string `json:"extras,omitempty"`
}

type SignedTx struct {
	TxID     string
	RawTx    string
	Encoding string
	Extra    map[string]interface{}
}

type ChainSigner interface {
	Type() ChainType
	CreateAccount(fields *framework.FieldData) (*Account, error)
	Sign(acct *Account, fields *framework.FieldData) (*SignedTx, error)
	ValidateAddress(addr string) (canonical string, err error)
	CreateFields() map[string]*framework.FieldSchema
	SignFields() map[string]*framework.FieldSchema
}

var registry = map[ChainType]ChainSigner{}

func Register(s ChainSigner) { registry[s.Type()] = s }

func Lookup(raw string) (ChainSigner, error) {
	s, ok := registry[ChainType(strings.ToLower(raw))]
	if !ok {
		return nil, fmt.Errorf("unsupported chain %q", raw)
	}
	return s, nil
}

func All() []ChainSigner {
	out := make([]ChainSigner, 0, len(registry))
	for _, s := range registry {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type() < out[j].Type() })
	return out
}

func ChainRegex() string {
	names := make([]string, 0, len(registry))
	for k := range registry {
		names = append(names, string(k))
	}
	sort.Strings(names)
	return `(?P<chain>` + strings.Join(names, "|") + `)`
}
