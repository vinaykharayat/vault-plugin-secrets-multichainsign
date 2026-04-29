# OpenBao Plugin: Multi-Chain Secrets Engine (multichainsign)

An OpenBao secrets engine plugin for managing accounts and signing transactions across multiple blockchains.

Supported chains:

- **Ethereum** — secp256k1 keys; legacy + EIP-155 + EIP-1559 (DynamicFeeTx) transaction signing.
- **Bitcoin** — secp256k1 keys; P2WPKH (native SegWit, default) and P2PKH addresses; mainnet/testnet/regtest networks.
- **Solana** — ed25519 keys; signs pre-compiled messages.
- **Tron** — secp256k1 keys; signs serialized `raw_data` protobuf bytes.

The plugin keeps private keys inside OpenBao's seal-wrapped storage and exposes chain-aware signing over a REST API. This is a rewrite of the original [ethsign](https://github.com/kaleido-io/vault-plugin-secrets-ethsign) port with breaking URL layout changes — see **Breaking changes** below.

## Breaking changes vs. `ethsign`

The flat `accounts/{address}` path layout has been removed. All paths now require a `{chain}` segment:

| Old (`ethsign`) | New (`multichainsign`) |
|---|---|
| `accounts/` | `accounts/{chain}/` |
| `accounts/{address}` | `accounts/{chain}/{address}` |
| `accounts/{address}/sign` | `accounts/{chain}/{address}/sign` |
| `export/accounts/{address}` | `export/accounts/{chain}/{address}` |

Existing stored accounts are not migrated. Clients must re-key any accounts they want to carry over.

## Build

```bash
go build -o openbao-plugin-secrets-multichainsign ./cmd/multichainsign/
```

## Installation

### 2. Install openbao

```bash
docker run \          
  --name openbao \     
  --publish 1337:1337 \
  -v ./config:/openbao/config \
  -v ./plugins:/plugins \
  -v ./policies:/policies \
  -v ./data:/openbao/data \
  openbao/openbao server \
    -config=/openbao/config/config.hcl
```

### 3. Copy the binary to the plugin directory

```bash
cp openbao-plugin-secrets-multichainsign /etc/openbao/plugins/
```

Make sure `plugin_directory` is set in your OpenBao server configuration:

```hcl
plugin_directory = "/etc/openbao/plugins"
```

### 4. Register the plugin

```bash
sha256sum openbao-plugin-secrets-multichainsign

export BAO_ADDR=http://127.0.0.1:1337

export BAO_CACERT=/openbao/tls/ca.crt

# If not yet initialized
bao operator init -key-shares=1 -key-threshold=1

# Unseal (paste the unseal key from init output)
bao operator unseal

# Authenticate with root token
read -s BAO_TOKEN && export BAO_TOKEN

# Verify
bao status

bao plugin register -sha256=$SHA256 secret openbao-plugin-secrets-multichainsign
```

### 5. Enable the secrets engine

```bash
bao secrets enable -path=signer openbao-plugin-secrets-multichainsign
```

## API Reference

`{chain}` must be one of: `ethereum`, `bitcoin`, `solana`, `tron`.

Per-account subtree:

| Method | Path | Description |
|--------|------|-------------|
| LIST   | `/signer/accounts/{chain}` | List all accounts on a chain |
| POST   | `/signer/accounts/{chain}` | Create a new account (or import a private key) |
| GET    | `/signer/accounts/{chain}/{address}` | Read an account (chain + address; no private key) |
| DELETE | `/signer/accounts/{chain}/{address}` | Delete an account |
| POST   | `/signer/accounts/{chain}/{address}/sign` | Sign a transaction |
| GET    | `/signer/export/accounts/{chain}/{address}` | Export an account including the private key |

HD derivation subtree (one master seed, signs by BIP-32 path — see [HD Derivation API](#hd-derivation-api-hd)):

| Method | Path | Description |
|--------|------|-------------|
| POST   | `/signer/hd/seed` | Initialize the master seed (admin-only) |
| DELETE | `/signer/hd/seed` | Wipe the master seed (admin-only) |
| GET    | `/signer/hd/{chain}/xpub?path=...` | Return an xpub for a secp256k1 chain (bitcoin, ethereum, tron) |
| POST   | `/signer/hd/solana/pubkeys` | Batch-derive Solana pubkeys from paths (ed25519) |
| POST   | `/signer/hd/{chain}/sign` | Derive from path, sign a transaction, zero the key |

## HD Derivation API (`hd/*`)

The `hd/` subtree derives keys from a single master seed instead of storing one key per address. This preserves HD reproducibility for callers that derive addresses by BIP-32 path (e.g. a sweeper generating per-payment wallets per `year/day/index`), while keeping the seed seal-wrapped and policy-isolated from the per-account `accounts/` subtree.

Derivation algorithms:

- **Ethereum / Bitcoin / Tron** — BIP-32 secp256k1. Xpub version bytes are pinned to mainnet regardless of target chain; the underlying scalar and chain code are chain-agnostic.
- **Solana** — SLIP-0010 ed25519. **All path segments must be hardened** (ed25519 requires it). There is no xpub concept; use `hd/solana/pubkeys` to batch-derive pubkeys instead.

Path syntax: `m/44'/60'/0'/0/0`. Trailing apostrophe marks a hardened segment. The `H` suffix is not accepted.

### Initialize the master seed

```bash
# Generate a 64-byte seed server-side
bao write -f signer/hd/seed

# Or import a hex seed (16-64 bytes after decoding)
bao write signer/hd/seed seed="<hex>"
```

The seed is never returned. Re-initializing without first deleting errors — delete explicitly if you intend to replace it:

```bash
bao delete signer/hd/seed
```

**Response** (init):
```json
{ "created": true, "seed_bytes": 64 }
```
### Create app role
bao auth enable approle
bao policy write wallet-sweeper ./openbao/policy.hcl
bao write auth/approle/role/wallet-sweeper token_policies=wallet-sweeper token_ttl=1h token_max_ttl=24h

//Get role_id
bao read auth/approle/role/wallet-sweeper/role-id

//Get secret_id
bao write -f auth/approle/role/wallet-sweeper/secret-id

### Create hot and funding wallet (inside sweeper)
bun run scripts/provision-wallet.js set    --type hot|funding --chain evm|btc|tron|sol [--private-key <hex>] [--force]
bun run scripts/provision-wallet.js show   --type hot|funding --chain evm|btc|tron|sol
bun run scripts/provision-wallet.js list   [--type hot|funding]
bun run scripts/provision-wallet.js remove --type hot|funding --chain evm|btc|tron|sol [--remove-plugin]

### Read an xpub (bitcoin / ethereum / tron)

```bash
bao read "signer/hd/ethereum/xpub" path="m/44'/60'/0'/0"
```

**Response:**
```json
{
  "chain": "ethereum",
  "path": "m/44'/60'/0'/0",
  "xpub": "xpub6...",
  "chainCode": "<hex>",
  "publicKey": "<compressed-hex>",
  "fingerprint": "<4-byte-hex>"
}
```

Callers can then use a BIP-32 library to derive child public keys off-plugin (no round-trip per child).

### Batch-derive Solana pubkeys

```bash
bao write signer/hd/solana/pubkeys \
    paths='["m/44'\''/501'\''/0'\''/0'\''", "m/44'\''/501'\''/1'\''/0'\''"]'
```

**Response:**
```json
{
  "keys": [
    { "path": "m/44'/501'/0'/0'", "pubkey": "<base58>" },
    { "path": "m/44'/501'/1'/0'", "pubkey": "<base58>" }
  ]
}
```

### Sign by HD path

`POST hd/{chain}/sign` accepts the same chain-specific transaction fields as `accounts/{chain}/{address}/sign` plus a required `path` (and, for Bitcoin, optional `network` / `addressType`, defaulting to `mainnet` / `p2wpkh`).

```bash
# Ethereum EIP-1559 via HD
bao write signer/hd/ethereum/sign \
    path="m/44'/60'/0'/0/0" \
    data="0x" to="0xf809..." nonce="1" gas="21000" value="1000000" chainId="1" \
    maxFeePerGas="30000000000" maxPriorityFeePerGas="2000000000"

# Bitcoin testnet P2WPKH via HD
bao write signer/hd/bitcoin/sign \
    path="m/84'/1'/0'/0/0" \
    network=testnet addressType=p2wpkh \
    inputs='[{"txid":"...","vout":0,"value":100000,"scriptPubKey":"0014..."}]' \
    outputs='[{"address":"tb1q...","value":90000}]'

# Solana via HD
bao write signer/hd/solana/sign \
    path="m/44'/501'/0'/0'" message="<base64>"

# Tron via HD
bao write signer/hd/tron/sign \
    path="m/44'/195'/0'/0/0" rawDataHex="0a02..."
```

**Response** (adds `path` and `address` to the per-account sign response):
```json
{
  "chain": "ethereum",
  "path": "m/44'/60'/0'/0/0",
  "address": "0x...",
  "transaction_hash": "0x...",
  "signed_transaction": "0x02...",
  "encoding": "hex"
}
```

The derived key lives in memory only for the duration of the call and is zeroed immediately after signing. The seed is never returned by any endpoint.

### Create Account

Generate a new account or import an existing private key. Chain-specific extras (e.g. Bitcoin `network`, `addressType`) are accepted in the request body.

```bash
# Ethereum — generate
bao write -f signer/accounts/ethereum

# Ethereum — import
bao write signer/accounts/ethereum \
    privateKey=ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2

# Bitcoin — testnet P2WPKH (default)
bao write signer/accounts/bitcoin network=testnet

# Bitcoin — legacy P2PKH on mainnet
bao write signer/accounts/bitcoin network=mainnet addressType=p2pkh

# Solana
bao write -f signer/accounts/solana

# Tron
bao write -f signer/accounts/tron
```

**Response:**
```json
{
  "chain": "ethereum",
  "address": "0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a"
}
```

### List Accounts

```bash
bao list signer/accounts/ethereum
```

### Read Account

```bash
bao read signer/accounts/ethereum/0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a
```

### Export Account

Returns the private key. Restrict via policies.

```bash
bao read signer/export/accounts/ethereum/0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a
```

### Delete Account

```bash
bao delete signer/accounts/ethereum/0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a
```

### Sign Transaction

Signing fields are chain-specific. The response always contains:

| Field | Description |
|---|---|
| `chain` | The chain the transaction was signed for. |
| `transaction_hash` | Chain-canonical txid / hash. |
| `signed_transaction` | Broadcast-ready bytes. |
| `encoding` | `hex`, `base64`, or `base58`. |

#### Ethereum

| Parameter | Required | Default | Description |
|---|---|---|---|
| `data` / `input` | Yes | | Hex-encoded call data or contract bytecode. |
| `to` | No | | Recipient address. Omit for contract creation. |
| `nonce` | Yes | | Transaction nonce. |
| `value` | No | 0 | Value in wei. |
| `gas` | No | 90000 | Gas limit. |
| `gasPrice` | No | 0 | Legacy-tx gas price in wei. Cannot be combined with `maxFeePerGas`. |
| `maxFeePerGas` | No (EIP-1559) | | Max fee per gas in wei. When set together with `maxPriorityFeePerGas`, a type-2 DynamicFeeTx is built and signed with the London signer. |
| `maxPriorityFeePerGas` | No (EIP-1559) | | Max priority fee per gas in wei. Required alongside `maxFeePerGas`. |
| `chainId` | No | 0 | Chain ID. Non-zero uses EIP-155 for legacy tx; required (non-zero) for EIP-1559. Zero uses Homestead. |

**Legacy vs EIP-1559.** If both `maxFeePerGas` and `maxPriorityFeePerGas` are present, the plugin builds a `DynamicFeeTx` (type 2) and signs with `NewLondonSigner(chainId)`; `chainId` must be non-zero. Otherwise the plugin falls back to `LegacyTx`. Setting both `gasPrice` (non-zero) and `maxFeePerGas` in the same request is rejected.

`signed_transaction` is hex.

```bash
# Legacy (EIP-155)
bao write signer/accounts/ethereum/0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a/sign \
    data="0x60fe47b10000000000000000000000000000000000000000000000000000000000000014" \
    to="0xf809410b0d6f047c603deb311979cd413e025a84" \
    nonce="1" gas="21000" gasPrice="1000000000" value="0" chainId="1"

# EIP-1559
bao write signer/accounts/ethereum/0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a/sign \
    data="0x" to="0xf809410b0d6f047c603deb311979cd413e025a84" \
    nonce="1" gas="21000" value="1000000000000000000" chainId="1" \
    maxFeePerGas="30000000000" maxPriorityFeePerGas="2000000000"
```

#### Bitcoin

The plugin is not a wallet; the caller must supply UTXO context.

| Parameter | Required | Default | Description |
|---|---|---|---|
| `inputs` | Yes | | Array of `{txid, vout, value (sats), scriptPubKey (hex)}`. `value` and `scriptPubKey` are required for SegWit sighashing. |
| `outputs` | Yes | | Array of `{address, value (sats)}`. |
| `locktime` | No | 0 | Transaction locktime. |
| `sighashType` | No | ALL | `ALL`, `NONE`, `SINGLE`, optionally `\|ANYONECANPAY`. |

`signed_transaction` is hex.

```bash
bao write signer/accounts/bitcoin/bc1q.../sign \
    inputs='[{"txid":"abc...","vout":0,"value":100000,"scriptPubKey":"0014..."}]' \
    outputs='[{"address":"bc1q...","value":90000}]'
```

#### Solana

Clients construct and compile the message off-plugin (including `recentBlockhash` and instructions). The plugin signs the bytes verbatim.

| Parameter | Required | Description |
|---|---|---|
| `message` | Yes | Base64-encoded compiled message bytes. The account's pubkey must be the first signer. Only single-signer messages are supported. |

`signed_transaction` is base64.

```bash
bao write signer/accounts/solana/<base58addr>/sign message="<base64>"
```

#### Tron

Clients construct the `raw_data` protobuf via TronGrid `/wallet/createtransaction` or a full node, then pass the hex.

| Parameter | Required | Description |
|---|---|---|
| `rawDataHex` | Yes | Hex-encoded serialized `Transaction.raw_data` protobuf. |

`signed_transaction` is hex (the full signed `Transaction` protobuf).

```bash
bao write signer/accounts/tron/T.../sign rawDataHex="0a02..."
```


## Security

- **Seal-wrapped storage**: the `accounts/` subtree and the `hd/seed` storage key are configured for seal wrapping, providing encryption at rest via OpenBao's seal mechanism.
- **Private keys are zeroed** in memory immediately after signing. Keys derived from the HD seed live only for the duration of a single sign call.
- **The HD master seed is write-once** — there is no read endpoint, and re-initializing over an existing seed is rejected. Explicitly `DELETE signer/hd/seed` to replace it.
- **Access policies**: scope the per-account and HD subtrees independently. The `hd/seed` path should be admin-only; workload tokens should only have the capabilities they need on `hd/{chain}/xpub`, `hd/solana/pubkeys`, and `hd/{chain}/sign`.

### Example policy

```hcl
# Per-account subtree — hot and funding wallets
path "signer/accounts/*" {
  capabilities = ["list", "read", "create", "update"]
}

# Exporting a private key is admin-only
path "signer/export/accounts/*" {
  capabilities = ["read"]
}

# HD subtree — per-derivation workloads
path "signer/hd/seed" {
  # Admin-only; workload tokens should not carry this capability.
  capabilities = ["update", "delete"]
}
path "signer/hd/+/xpub" {
  capabilities = ["read"]
}
path "signer/hd/solana/pubkeys" {
  capabilities = ["update"]
}
path "signer/hd/+/sign" {
  capabilities = ["create", "update"]
}
```

## License

Apache License 2.0 (same as the original `vault-plugin-secrets-ethsign`).
