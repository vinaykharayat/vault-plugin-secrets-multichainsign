package chains

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/openbao/openbao/sdk/v2/framework"
)

func init() { Register(&bitcoin{}) }

type bitcoin struct{}

func (bitcoin) Type() ChainType { return ChainBitcoin }

func (bitcoin) CreateFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"privateKey": {
			Type:        framework.TypeString,
			Description: "Hex-encoded secp256k1 private key (64 chars). If present, imports rather than generates.",
			Default:     "",
		},
		"network": {
			Type:        framework.TypeString,
			Description: "Bitcoin network: mainnet | testnet | regtest. Default mainnet.",
			Default:     "mainnet",
		},
		"addressType": {
			Type:        framework.TypeString,
			Description: "Address script type: p2wpkh (native SegWit, default) | p2pkh (legacy).",
			Default:     "p2wpkh",
		},
	}
}

func (bitcoin) SignFields() map[string]*framework.FieldSchema {
	return map[string]*framework.FieldSchema{
		"inputs": {
			Type: framework.TypeSlice,
			Description: "List of UTXOs to spend. Each element: " +
				"{txid: hex, vout: uint, value: satoshis (uint64, required for segwit sighash), scriptPubKey: hex of prev output script}.",
		},
		"outputs": {
			Type:        framework.TypeSlice,
			Description: "List of outputs. Each element: {address: string, value: satoshis (uint64)}.",
		},
		"locktime": {
			Type:        framework.TypeInt,
			Description: "(optional, default 0) Transaction locktime.",
			Default:     0,
		},
		"sighashType": {
			Type:        framework.TypeString,
			Description: "(optional, default ALL) Sighash type: ALL | NONE | SINGLE (optional |ANYONECANPAY).",
			Default:     "ALL",
		},
	}
}

func btcParams(network string) (*chaincfg.Params, error) {
	switch strings.ToLower(network) {
	case "", "mainnet":
		return &chaincfg.MainNetParams, nil
	case "testnet", "testnet3":
		return &chaincfg.TestNet3Params, nil
	case "regtest":
		return &chaincfg.RegressionNetParams, nil
	}
	return nil, fmt.Errorf("unknown bitcoin network %q", network)
}

func (b bitcoin) ValidateAddress(addr string) (string, error) {
	// Decode against every supported network so a testnet/regtest address doesn't fail here;
	// load-time mismatch is caught separately by Sign using the account's stored network.
	for _, net := range []*chaincfg.Params{&chaincfg.MainNetParams, &chaincfg.TestNet3Params, &chaincfg.RegressionNetParams} {
		if _, err := btcutil.DecodeAddress(addr, net); err == nil {
			return addr, nil
		}
	}
	return "", fmt.Errorf("malformed bitcoin address")
}

func (b bitcoin) CreateAccount(fields *framework.FieldData) (*Account, error) {
	network := fields.Get("network").(string)
	addressType := strings.ToLower(fields.Get("addressType").(string))
	if addressType == "" {
		addressType = "p2wpkh"
	}
	if addressType != "p2wpkh" && addressType != "p2pkh" {
		return nil, fmt.Errorf("unsupported bitcoin addressType %q (want p2wpkh or p2pkh)", addressType)
	}

	params, err := btcParams(network)
	if err != nil {
		return nil, err
	}

	var priv *btcec.PrivateKey
	keyInput := strings.TrimPrefix(fields.Get("privateKey").(string), "0x")
	if keyInput != "" {
		raw, err := hex.DecodeString(keyInput)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("privateKey must be a 32-byte hex string")
		}
		priv, _ = btcec.PrivKeyFromBytes(raw)
	} else {
		priv, err = btcec.NewPrivateKey()
		if err != nil {
			return nil, err
		}
	}

	pub := priv.PubKey().SerializeCompressed()
	pubHash := btcutil.Hash160(pub)

	var address string
	switch addressType {
	case "p2wpkh":
		addr, err := btcutil.NewAddressWitnessPubKeyHash(pubHash, params)
		if err != nil {
			return nil, err
		}
		address = addr.EncodeAddress()
	case "p2pkh":
		addr, err := btcutil.NewAddressPubKeyHash(pubHash, params)
		if err != nil {
			return nil, err
		}
		address = addr.EncodeAddress()
	}

	privBytes := priv.Serialize()
	defer zeroBytes(privBytes)

	return &Account{
		Chain:      ChainBitcoin,
		Address:    address,
		PrivateKey: hex.EncodeToString(privBytes),
		PublicKey:  hex.EncodeToString(pub),
		Extras: map[string]string{
			"network":     strings.ToLower(fields.Get("network").(string)),
			"addressType": addressType,
		},
	}, nil
}

type btcInput struct {
	TxID         string
	Vout         uint32
	Value        int64
	ScriptPubKey []byte
}

type btcOutput struct {
	Address string
	Value   int64
}

func parseBTCInputs(raw interface{}) ([]btcInput, error) {
	arr, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("inputs must be an array")
	}
	out := make([]btcInput, 0, len(arr))
	for i, el := range arr {
		m, ok := el.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("inputs[%d] must be an object", i)
		}
		txidS, _ := m["txid"].(string)
		if txidS == "" {
			return nil, fmt.Errorf("inputs[%d].txid is required", i)
		}
		vout, err := toUint32(m["vout"])
		if err != nil {
			return nil, fmt.Errorf("inputs[%d].vout: %w", i, err)
		}
		value, err := toInt64(m["value"])
		if err != nil {
			return nil, fmt.Errorf("inputs[%d].value: %w", i, err)
		}
		spkS, _ := m["scriptPubKey"].(string)
		if spkS == "" {
			return nil, fmt.Errorf("inputs[%d].scriptPubKey is required", i)
		}
		spk, err := hex.DecodeString(strings.TrimPrefix(spkS, "0x"))
		if err != nil {
			return nil, fmt.Errorf("inputs[%d].scriptPubKey: invalid hex", i)
		}
		out = append(out, btcInput{TxID: txidS, Vout: vout, Value: value, ScriptPubKey: spk})
	}
	return out, nil
}

func parseBTCOutputs(raw interface{}) ([]btcOutput, error) {
	arr, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("outputs must be an array")
	}
	out := make([]btcOutput, 0, len(arr))
	for i, el := range arr {
		m, ok := el.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("outputs[%d] must be an object", i)
		}
		addr, _ := m["address"].(string)
		if addr == "" {
			return nil, fmt.Errorf("outputs[%d].address is required", i)
		}
		value, err := toInt64(m["value"])
		if err != nil {
			return nil, fmt.Errorf("outputs[%d].value: %w", i, err)
		}
		out = append(out, btcOutput{Address: addr, Value: value})
	}
	return out, nil
}

func parseSighashType(s string) (txscript.SigHashType, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return txscript.SigHashAll, nil
	}
	var base txscript.SigHashType
	anyoneCanPay := strings.Contains(s, "|ANYONECANPAY")
	s = strings.TrimSuffix(s, "|ANYONECANPAY")
	switch s {
	case "ALL":
		base = txscript.SigHashAll
	case "NONE":
		base = txscript.SigHashNone
	case "SINGLE":
		base = txscript.SigHashSingle
	default:
		return 0, fmt.Errorf("unknown sighashType %q", s)
	}
	if anyoneCanPay {
		base |= txscript.SigHashAnyOneCanPay
	}
	return base, nil
}

func (b bitcoin) Sign(acct *Account, fields *framework.FieldData) (*SignedTx, error) {
	network := acct.Extras["network"]
	addressType := acct.Extras["addressType"]
	if addressType == "" {
		addressType = "p2wpkh"
	}

	params, err := btcParams(network)
	if err != nil {
		return nil, err
	}

	// Sanity-check the stored address decodes against the stored network.
	if _, err := btcutil.DecodeAddress(acct.Address, params); err != nil {
		return nil, fmt.Errorf("bitcoin address %q does not match network %q", acct.Address, network)
	}

	inputs, err := parseBTCInputs(fields.Get("inputs"))
	if err != nil {
		return nil, err
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("at least one input is required")
	}
	outputs, err := parseBTCOutputs(fields.Get("outputs"))
	if err != nil {
		return nil, err
	}
	if len(outputs) == 0 {
		return nil, fmt.Errorf("at least one output is required")
	}

	locktime, err := toUint32(fields.Get("locktime"))
	if err != nil {
		return nil, fmt.Errorf("invalid locktime: %w", err)
	}

	sighash, err := parseSighashType(fields.Get("sighashType").(string))
	if err != nil {
		return nil, err
	}

	privBytes, err := hex.DecodeString(strings.TrimPrefix(acct.PrivateKey, "0x"))
	if err != nil {
		return nil, fmt.Errorf("stored private key is not valid hex")
	}
	defer zeroBytes(privBytes)
	priv, _ := btcec.PrivKeyFromBytes(privBytes)

	tx := wire.NewMsgTx(2)
	tx.LockTime = locktime

	for _, in := range inputs {
		h, err := chainhash.NewHashFromStr(in.TxID)
		if err != nil {
			return nil, fmt.Errorf("invalid input txid %q", in.TxID)
		}
		tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(h, in.Vout), nil, nil))
	}

	for _, out := range outputs {
		addr, err := btcutil.DecodeAddress(out.Address, params)
		if err != nil {
			return nil, fmt.Errorf("invalid output address %q on %s: %w", out.Address, network, err)
		}
		pkScript, err := txscript.PayToAddrScript(addr)
		if err != nil {
			return nil, err
		}
		tx.AddTxOut(wire.NewTxOut(out.Value, pkScript))
	}

	// Build the prev-output fetcher used for both segwit sighash calc and engine-side verification.
	prevFetcher := txscript.NewMultiPrevOutFetcher(nil)
	for i, in := range inputs {
		prevFetcher.AddPrevOut(tx.TxIn[i].PreviousOutPoint, &wire.TxOut{
			Value:    in.Value,
			PkScript: in.ScriptPubKey,
		})
	}
	sigHashes := txscript.NewTxSigHashes(tx, prevFetcher)

	switch addressType {
	case "p2wpkh":
		for i, in := range inputs {
			witness, err := txscript.WitnessSignature(
				tx, sigHashes, i, in.Value, in.ScriptPubKey,
				sighash, priv, true,
			)
			if err != nil {
				return nil, fmt.Errorf("p2wpkh sign input %d: %w", i, err)
			}
			tx.TxIn[i].Witness = witness
		}
	case "p2pkh":
		for i, in := range inputs {
			sigScript, err := txscript.SignatureScript(
				tx, i, in.ScriptPubKey, sighash, priv, true,
			)
			if err != nil {
				return nil, fmt.Errorf("p2pkh sign input %d: %w", i, err)
			}
			tx.TxIn[i].SignatureScript = sigScript
		}
	default:
		return nil, fmt.Errorf("unsupported addressType %q", addressType)
	}

	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return nil, err
	}

	return &SignedTx{
		TxID:     tx.TxHash().String(),
		RawTx:    hex.EncodeToString(buf.Bytes()),
		Encoding: "hex",
	}, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func toInt64(v interface{}) (int64, error) {
	switch x := v.(type) {
	case nil:
		return 0, fmt.Errorf("missing numeric value")
	case int:
		return int64(x), nil
	case int32:
		return int64(x), nil
	case int64:
		return x, nil
	case uint:
		return int64(x), nil
	case uint32:
		return int64(x), nil
	case uint64:
		return int64(x), nil
	case float32:
		return int64(x), nil
	case float64:
		return int64(x), nil
	case string:
		if x == "" {
			return 0, fmt.Errorf("missing numeric value")
		}
		var out int64
		_, err := fmt.Sscanf(x, "%d", &out)
		if err != nil {
			return 0, fmt.Errorf("not a number: %q", x)
		}
		return out, nil
	}
	return 0, fmt.Errorf("unexpected numeric type %T", v)
}

func toUint32(v interface{}) (uint32, error) {
	n, err := toInt64(v)
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, fmt.Errorf("negative not allowed")
	}
	return uint32(n), nil
}
