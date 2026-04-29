package chains

import (
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/openbao/openbao/sdk/v2/framework"
	"golang.org/x/crypto/sha3"
)

func init() { Register(&ethereum{}) }

type ethereum struct{}

func (ethereum) Type() ChainType { return ChainEthereum }

func (ethereum) CreateFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"privateKey": {
			Type:        framework.TypeString,
			Description: "Hex-encoded secp256k1 private key (32-byte / 64-char, optional 0x prefix). If present, imports rather than generates.",
			Default:     "",
		},
	}
}

func (ethereum) SignFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"to": {
			Type:        framework.TypeString,
			Description: "(optional when creating a new contract) The recipient address.",
			Default:     "",
		},
		"data": {
			Type:        framework.TypeString,
			Description: "Compiled contract code or ABI-encoded call data (hex).",
		},
		"input": {
			Type:        framework.TypeString,
			Description: "Alias for 'data' to match go-ethereum naming.",
		},
		"value": {
			Type:        framework.TypeString,
			Description: "(optional) Value sent with this transaction (wei).",
		},
		"nonce": {
			Type:        framework.TypeString,
			Description: "Transaction nonce.",
		},
		"gas": {
			Type:        framework.TypeString,
			Description: "(optional, default 90000) Gas limit.",
			Default:     "90000",
		},
		"gasPrice": {
			Type:        framework.TypeString,
			Description: "(optional, legacy tx only, default 0) Gas price in wei. Cannot be combined with maxFeePerGas.",
			Default:     "0",
		},
		"maxFeePerGas": {
			Type:        framework.TypeString,
			Description: "(optional, EIP-1559) Max fee per gas in wei. When both maxFeePerGas and maxPriorityFeePerGas are non-empty, a DynamicFeeTx (type-2) is built and signed with the London signer.",
			Default:     "",
		},
		"maxPriorityFeePerGas": {
			Type:        framework.TypeString,
			Description: "(optional, EIP-1559) Max priority fee per gas in wei. Required alongside maxFeePerGas to enter the EIP-1559 branch.",
			Default:     "",
		},
		"chainId": {
			Type:        framework.TypeString,
			Description: "(optional, default 0) Chain ID. Non-zero uses EIP-155 signer, zero uses Homestead. Required (non-zero) for EIP-1559.",
			Default:     "0",
		},
	}
}

func (e ethereum) ValidateAddress(addr string) (string, error) {
	matched, err := regexp.MatchString("^(0x)?[0-9a-fA-F]{40}$", addr)
	if !matched || err != nil {
		return "", fmt.Errorf("malformatted ethereum address")
	}
	if !strings.HasPrefix(addr, "0x") {
		addr = "0x" + addr
	}
	return strings.ToLower(addr), nil
}

func (e ethereum) CreateAccount(fields *framework.FieldData) (*Account, error) {
	keyInput := fields.Get("privateKey").(string)
	var privateKey *ecdsa.PrivateKey
	var privateKeyString string
	var err error

	if keyInput != "" {
		re := regexp.MustCompile("[0-9a-fA-F]{64}$")
		key := re.FindString(keyInput)
		if key == "" {
			return nil, fmt.Errorf("privateKey must be a 32-byte hexidecimal string")
		}
		privateKey, err = crypto.HexToECDSA(key)
		if err != nil {
			return nil, fmt.Errorf("Error reconstructing private key from input hex")
		}
		privateKeyString = key
	} else {
		privateKey, err = crypto.GenerateKey()
		if err != nil {
			return nil, err
		}
		privateKeyString = hexutil.Encode(crypto.FromECDSA(privateKey))[2:]
	}
	defer zeroECDSA(privateKey)

	publicKey := privateKey.Public()
	publicKeyECDSA, _ := publicKey.(*ecdsa.PublicKey)
	publicKeyBytes := crypto.FromECDSAPub(publicKeyECDSA)
	// Match the original plugin's pubkey encoding: strip the 0x04 SEC1 prefix byte
	// (publicKeyBytes is 65 bytes: 0x04 || X || Y).
	publicKeyString := hexutil.Encode(publicKeyBytes)[4:]

	h := sha3.NewLegacyKeccak256()
	h.Write(publicKeyBytes[1:])
	address := hexutil.Encode(h.Sum(nil)[12:])

	return &Account{
		Chain:      ChainEthereum,
		Address:    address,
		PrivateKey: privateKeyString,
		PublicKey:  publicKeyString,
	}, nil
}

func (e ethereum) Sign(acct *Account, fields *framework.FieldData) (*SignedTx, error) {
	dataInput := fields.Get("data").(string)
	if dataInput == "" {
		dataInput = fields.Get("input").(string)
	}
	if len(dataInput) > 2 && dataInput[0:2] != "0x" {
		dataInput = "0x" + dataInput
	}
	txDataToSign, err := hexutil.Decode(dataInput)
	if err != nil {
		return nil, err
	}

	amount := validNumber(fields.Get("value").(string))
	if amount == nil {
		return nil, fmt.Errorf("Invalid amount for the 'value' field")
	}

	rawAddressTo := fields.Get("to").(string)

	chainId := validNumber(fields.Get("chainId").(string))
	if chainId == nil {
		return nil, fmt.Errorf("Invalid 'chainId' value")
	}

	gasLimitIn := validNumber(fields.Get("gas").(string))
	if gasLimitIn == nil {
		return nil, fmt.Errorf("Invalid gas limit")
	}
	gasLimit := gasLimitIn.Uint64()

	gasPrice := validNumber(fields.Get("gasPrice").(string))

	maxFeeRaw := fields.Get("maxFeePerGas").(string)
	maxPriorityRaw := fields.Get("maxPriorityFeePerGas").(string)
	eip1559 := maxFeeRaw != "" && maxPriorityRaw != ""

	gasPriceRaw, gasPriceSet := fields.GetOk("gasPrice")
	if maxFeeRaw != "" && gasPriceSet && gasPriceRaw.(string) != "" && gasPriceRaw.(string) != "0" {
		return nil, fmt.Errorf("cannot set both gasPrice and maxFeePerGas")
	}

	privateKey, err := crypto.HexToECDSA(acct.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("Error reconstructing private key from retrieved hex")
	}
	defer zeroECDSA(privateKey)

	nonceIn := validNumber(fields.Get("nonce").(string))
	if nonceIn == nil {
		return nil, fmt.Errorf("Invalid nonce")
	}
	nonce := nonceIn.Uint64()

	var tx *types.Transaction
	if eip1559 {
		if big.NewInt(0).Cmp(chainId) == 0 {
			return nil, fmt.Errorf("chainId is required (non-zero) for EIP-1559 transactions")
		}
		maxFee := validNumber(maxFeeRaw)
		if maxFee == nil {
			return nil, fmt.Errorf("Invalid maxFeePerGas")
		}
		maxPriority := validNumber(maxPriorityRaw)
		if maxPriority == nil {
			return nil, fmt.Errorf("Invalid maxPriorityFeePerGas")
		}
		dynTx := &types.DynamicFeeTx{
			ChainID:   chainId,
			Nonce:     nonce,
			GasTipCap: maxPriority,
			GasFeeCap: maxFee,
			Gas:       gasLimit,
			Value:     amount,
			Data:      txDataToSign,
		}
		if rawAddressTo != "" {
			toAddress := common.HexToAddress(rawAddressTo)
			dynTx.To = &toAddress
		}
		tx = types.NewTx(dynTx)
	} else if rawAddressTo == "" {
		tx = types.NewTx(&types.LegacyTx{
			Nonce:    nonce,
			Value:    amount,
			Gas:      gasLimit,
			GasPrice: gasPrice,
			Data:     txDataToSign,
		})
	} else {
		toAddress := common.HexToAddress(rawAddressTo)
		tx = types.NewTx(&types.LegacyTx{
			Nonce:    nonce,
			To:       &toAddress,
			Value:    amount,
			Gas:      gasLimit,
			GasPrice: gasPrice,
			Data:     txDataToSign,
		})
	}

	var signer types.Signer
	switch {
	case eip1559:
		signer = types.NewLondonSigner(chainId)
	case big.NewInt(0).Cmp(chainId) == 0:
		signer = types.HomesteadSigner{}
	default:
		signer = types.NewEIP155Signer(chainId)
	}
	signedTx, err := types.SignTx(tx, signer, privateKey)
	if err != nil {
		return nil, err
	}

	signedBytes, err := signedTx.MarshalBinary()
	if err != nil {
		return nil, err
	}

	return &SignedTx{
		TxID:     signedTx.Hash().Hex(),
		RawTx:    hexutil.Encode(signedBytes),
		Encoding: "hex",
	}, nil
}

func zeroECDSA(k *ecdsa.PrivateKey) {
	if k == nil || k.D == nil {
		return
	}
	b := k.D.Bits()
	for i := range b {
		b[i] = 0
	}
}

// validNumber parses a numeric string into a *big.Int. Returns nil when malformed.
// Empty string maps to 0, matching the plugin's original contract.
func validNumber(input string) *big.Int {
	if input == "" {
		return big.NewInt(0)
	}
	matched, err := regexp.MatchString("([0-9])", input)
	if !matched || err != nil {
		return nil
	}
	amount := new(big.Int)
	if _, ok := amount.SetString(input, 0); !ok {
		return nil
	}
	return amount.Abs(amount)
}
