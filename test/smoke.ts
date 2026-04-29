// Smoke test for the multichainsign OpenBao secrets engine.
//
// Usage:
//   bun run test/smoke.ts
//
// Prereqs:
//   1. An OpenBao server is running and reachable:
//        bao server -dev -dev-root-token-id=root -dev-plugin-dir=$PWD
//   2. The plugin is built, registered, and enabled at MOUNT_PATH (default "signer"):
//        go build -o openbao-plugin-secrets-multichainsign ./cmd/multichainsign
//        SHA=$(shasum -a 256 openbao-plugin-secrets-multichainsign | cut -d' ' -f1)
//        bao plugin register -sha256=$SHA secret openbao-plugin-secrets-multichainsign
//        bao secrets enable -path=signer openbao-plugin-secrets-multichainsign
//
// Env overrides:
//   OPENBAO_ADDR   (default http://127.0.0.1:8200)
//   OPENBAO_TOKEN  (default root)
//   MOUNT_PATH     (default signer)

const ADDR = process.env.OPENBAO_ADDR ?? "http://127.0.0.1:1337";
const TOKEN = process.env.OPENBAO_TOKEN ?? "foobar";
const MOUNT = process.env.MOUNT_PATH ?? "signer";

// ---- HTTP helpers ----

type Json = Record<string, unknown>;

async function call(method: "POST" | "GET" | "DELETE", path: string, body?: Json): Promise<any> {
  const res = await fetch(`${ADDR}/v1/${path}`, {
    method,
    headers: {
      "X-Vault-Token": TOKEN,
      "Content-Type": "application/json",
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const txt = await res.text();
  if (!res.ok) throw new Error(`${method} ${path} → ${res.status}: ${txt}`);
  return txt ? JSON.parse(txt) : null;
}

async function listOp(path: string): Promise<any> {
  const res = await fetch(`${ADDR}/v1/${path}?list=true`, {
    headers: { "X-Vault-Token": TOKEN },
  });
  const txt = await res.text();
  if (!res.ok) throw new Error(`LIST ${path} → ${res.status}: ${txt}`);
  return JSON.parse(txt);
}

// ---- Encoding helpers ----

function hexEncode(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function hexDecode(h: string): Uint8Array {
  const s = h.startsWith("0x") ? h.slice(2) : h;
  if (s.length % 2) throw new Error("odd-length hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function b64Encode(b: Uint8Array): string {
  return Buffer.from(b).toString("base64");
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58Decode(s: string): Uint8Array {
  let num = 0n;
  for (const c of s) {
    const idx = B58.indexOf(c);
    if (idx < 0) throw new Error(`invalid base58 char: ${c}`);
    num = num * 58n + BigInt(idx);
  }
  let leading = 0;
  for (const c of s) {
    if (c === "1") leading++;
    else break;
  }
  const hex = num === 0n ? "" : num.toString(16);
  const padded = hex.length % 2 ? "0" + hex : hex;
  const body = padded ? hexDecode(padded) : new Uint8Array();
  const out = new Uint8Array(leading + body.length);
  out.set(body, leading);
  return out;
}

// bech32 / bech32m decode — enough to extract a P2WPKH 20-byte program from a bc1/tb1/bcrt1 address.
const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST = 0x2bc830a3;

function bech32Polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i];
  }
  return chk;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function bech32Decode(addr: string): { hrp: string; witver: number; program: Uint8Array } {
  const lower = addr.toLowerCase();
  if (lower.length > 90) throw new Error("bech32: too long");
  const sepIdx = lower.lastIndexOf("1");
  if (sepIdx < 1 || sepIdx + 7 > lower.length) throw new Error("bech32: invalid separator");
  const hrp = lower.slice(0, sepIdx);
  const data: number[] = [];
  for (const c of lower.slice(sepIdx + 1)) {
    const v = BECH32.indexOf(c);
    if (v < 0) throw new Error(`bech32: invalid data char ${c}`);
    data.push(v);
  }
  const poly = bech32Polymod([...bech32HrpExpand(hrp), ...data]);
  if (poly !== 1 && poly !== BECH32M_CONST) throw new Error(`bech32: checksum failed (${poly.toString(16)})`);
  const witver = data[0];
  const words = data.slice(1, -6);
  let acc = 0;
  let bits = 0;
  const prog: number[] = [];
  for (const v of words) {
    acc = (acc << 5) | v;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      prog.push((acc >> bits) & 0xff);
    }
  }
  return { hrp, witver, program: new Uint8Array(prog) };
}

function compactU16(v: number): Uint8Array {
  const out: number[] = [];
  let n = v;
  while (true) {
    if (n < 0x80) {
      out.push(n);
      break;
    }
    out.push((n & 0x7f) | 0x80);
    n >>>= 7;
  }
  return new Uint8Array(out);
}

function concat(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

// ---- Test runner ----

const results: { name: string; ok: boolean; err?: string }[] = [];

async function run(name: string, fn: () => Promise<void>): Promise<void> {
  const started = Date.now();
  try {
    await fn();
    const ms = Date.now() - started;
    console.log(`  \x1b[32m✓\x1b[0m ${name} (${ms}ms)`);
    results.push({ name, ok: true });
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    console.log(`  \x1b[31m✗\x1b[0m ${name}`);
    for (const line of msg.split("\n")) console.log(`      ${line}`);
    results.push({ name, ok: false, err: msg });
  }
}

// ---- Tests ----

console.log(`multichainsign smoke test — ${ADDR}  mount=${MOUNT}\n`);

await run("ethereum: import → read → list → sign (EIP-155) → export → delete", async () => {
  const imported = await call("POST", `${MOUNT}/accounts/ethereum`, {
    privateKey: "ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2",
  });
  const addr = imported.data.address as string;
  if (addr !== "0xd5bcc62d9b1087a5cfec116c24d6187dd40fdf8a") {
    throw new Error(`unexpected deterministic address: ${addr}`);
  }

  const read = await call("GET", `${MOUNT}/accounts/ethereum/${addr}`);
  if (read.data.address !== addr) throw new Error("read returned wrong address");
  if (read.data.chain !== "ethereum") throw new Error(`read returned chain=${read.data.chain}`);

  const list = await listOp(`${MOUNT}/accounts/ethereum`);
  if (!list.data.keys.includes(addr)) throw new Error("address missing from list");

  const signed = await call("POST", `${MOUNT}/accounts/ethereum/${addr}/sign`, {
    to: "0xf809410b0d6f047c603deb311979cd413e025a84",
    nonce: "3",
    gas: "50000",
    gasPrice: "0",
    chainId: "12345",
    data: "0x60fe47b10000000000000000000000000000000000000000000000000000000000000014",
  });
  if (!String(signed.data.signed_transaction).startsWith("0x")) throw new Error("signed_transaction is not 0x-hex");
  if (signed.data.encoding !== "hex") throw new Error(`expected encoding=hex, got ${signed.data.encoding}`);
  if (!String(signed.data.transaction_hash).startsWith("0x")) throw new Error("transaction_hash is not 0x-hex");

  const exported = await call("GET", `${MOUNT}/export/accounts/ethereum/${addr}`);
  if (exported.data.privateKey !== "ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2") {
    throw new Error("exported privateKey mismatch");
  }

  await call("DELETE", `${MOUNT}/accounts/ethereum/${addr}`);
});

await run("bitcoin: create testnet P2WPKH → sign UTXO spend → export → delete", async () => {
  const created = await call("POST", `${MOUNT}/accounts/bitcoin`, {
    network: "testnet",
    addressType: "p2wpkh",
  });
  const addr = created.data.address as string;
  if (!addr.startsWith("tb1q")) throw new Error(`expected tb1q… address, got ${addr}`);

  // Derive the P2WPKH scriptPubKey from the address: 0x00 0x14 || HASH160(pubkey).
  const { program, witver } = bech32Decode(addr);
  if (witver !== 0 || program.length !== 20) throw new Error("not a P2WPKH v0 20-byte program");
  const spk = new Uint8Array(22);
  spk[0] = 0x00;
  spk[1] = 0x14;
  spk.set(program, 2);

  const signed = await call("POST", `${MOUNT}/accounts/bitcoin/${addr}/sign`, {
    inputs: [
      {
        txid: "0000000000000000000000000000000000000000000000000000000000000001",
        vout: 0,
        value: 100000,
        scriptPubKey: hexEncode(spk),
      },
    ],
    outputs: [{ address: addr, value: 90000 }],
  });
  if (signed.data.encoding !== "hex") throw new Error(`expected encoding=hex, got ${signed.data.encoding}`);
  if (!/^[0-9a-f]{200,}$/.test(signed.data.signed_transaction)) {
    throw new Error(`signed_transaction doesn't look like hex: ${signed.data.signed_transaction.slice(0, 40)}…`);
  }

  const exported = await call("GET", `${MOUNT}/export/accounts/bitcoin/${addr}`);
  if ((exported.data.privateKey as string).length !== 64) throw new Error("exported privateKey is not 64 hex chars");
  if (exported.data.extras?.network !== "testnet") throw new Error("extras.network not testnet");
  if (exported.data.extras?.addressType !== "p2wpkh") throw new Error("extras.addressType not p2wpkh");

  await call("DELETE", `${MOUNT}/accounts/bitcoin/${addr}`);
});

await run("solana: create → sign minimal 1-signer message → delete", async () => {
  const created = await call("POST", `${MOUNT}/accounts/solana`, {});
  const addr = created.data.address as string;
  const pub = base58Decode(addr);
  if (pub.length !== 32) throw new Error(`pubkey should be 32 bytes, got ${pub.length}`);

  // Minimal legacy Solana message (single signer = this account):
  //   header: 0x01 numRequiredSignatures | 0x00 numReadonlySigned | 0x00 numReadonlyUnsigned
  //   compactU16(1) accountKeysLen
  //   32-byte pubkey
  //   32-byte zero recentBlockhash
  //   compactU16(0) instructionsLen
  const msg = concat([
    new Uint8Array([0x01, 0x00, 0x00]),
    compactU16(1),
    pub,
    new Uint8Array(32),
    compactU16(0),
  ]);

  const signed = await call("POST", `${MOUNT}/accounts/solana/${addr}/sign`, {
    message: b64Encode(msg),
  });
  if (signed.data.encoding !== "base64") throw new Error(`expected encoding=base64, got ${signed.data.encoding}`);
  const rawTx = Buffer.from(signed.data.signed_transaction, "base64");
  if (rawTx[0] !== 0x01) throw new Error(`expected 1 signature slot, got ${rawTx[0]}`);
  if (rawTx.length !== 1 + 64 + msg.length) throw new Error(`signed tx length wrong: ${rawTx.length}`);

  await call("DELETE", `${MOUNT}/accounts/solana/${addr}`);
});

await run("tron: create → sign arbitrary raw_data hex → delete", async () => {
  const created = await call("POST", `${MOUNT}/accounts/tron`, {
    privateKey: "b0c10be51b2ec81ac260bd5a2a80ccdcf7d7c9efcd6c3d3e5b1eaa3e8baf23b1",
  });
  const addr = created.data.address as string;
  if (!addr.startsWith("T")) throw new Error(`expected T… address, got ${addr}`);

  const rawHex = "0a" + "ab".repeat(32); // arbitrary 33 bytes — we're testing signing, not broadcast
  const signed = await call("POST", `${MOUNT}/accounts/tron/${addr}/sign`, { rawDataHex: rawHex });
  if (signed.data.encoding !== "hex") throw new Error(`expected encoding=hex, got ${signed.data.encoding}`);
  if (!/^[0-9a-f]{64}$/.test(signed.data.transaction_hash)) throw new Error("transaction_hash isn't 32-byte hex");

  await call("DELETE", `${MOUNT}/accounts/tron/${addr}`);
});

await run("ethereum: sign EIP-1559 (type-2 DynamicFeeTx)", async () => {
  const imported = await call("POST", `${MOUNT}/accounts/ethereum`, {
    privateKey: "ec85999367d32fbbe02dd600a2a44550b95274cc67d14375a9f0bce233f13ad2",
  });
  const addr = imported.data.address as string;
  const signed = await call("POST", `${MOUNT}/accounts/ethereum/${addr}/sign`, {
    to: "0xf809410b0d6f047c603deb311979cd413e025a84",
    nonce: "1",
    gas: "21000",
    value: "1000000",
    chainId: "1",
    maxFeePerGas: "30000000000",
    maxPriorityFeePerGas: "2000000000",
    data: "0x",
  });
  const raw = String(signed.data.signed_transaction);
  // Typed transactions are hex-encoded with the type byte (0x02) as the first byte after the 0x prefix.
  if (!raw.startsWith("0x02")) throw new Error(`expected type-2 envelope 0x02 prefix, got ${raw.slice(0, 6)}`);
  await call("DELETE", `${MOUNT}/accounts/ethereum/${addr}`);
});

await run("hd: init seed → xpub → sign (ethereum EIP-1559) → wipe", async () => {
  // Deterministic seed; mirrors backend_hd_test.go.
  const seedHex =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

  // Start clean: if a prior run left a seed in place, wipe it.
  try { await call("DELETE", `${MOUNT}/hd/seed`); } catch {}

  const init = await call("POST", `${MOUNT}/hd/seed`, { seed: seedHex });
  if (init.data.created !== true) throw new Error(`expected created=true, got ${JSON.stringify(init.data)}`);

  const xpub = await call("GET", `${MOUNT}/hd/ethereum/xpub?path=${encodeURIComponent("m/44'/60'/0'/0")}`);
  if (!String(xpub.data.xpub).startsWith("xpub")) throw new Error("xpub missing or malformed");

  const signed = await call("POST", `${MOUNT}/hd/ethereum/sign`, {
    path: "m/44'/60'/0'/0/0",
    to: "0xf809410b0d6f047c603deb311979cd413e025a84",
    nonce: "1",
    gas: "21000",
    value: "1000000",
    chainId: "1",
    maxFeePerGas: "30000000000",
    maxPriorityFeePerGas: "2000000000",
    data: "0x",
  });
  if (!String(signed.data.address).startsWith("0x")) throw new Error("HD sign response missing derived address");
  const raw = String(signed.data.signed_transaction);
  if (!raw.startsWith("0x02")) throw new Error(`expected type-2 envelope, got ${raw.slice(0, 6)}`);

  const solana = await call("POST", `${MOUNT}/hd/solana/pubkeys`, {
    paths: ["m/44'/501'/0'/0'", "m/44'/501'/1'/0'"],
  });
  const keys = solana.data.keys as Array<{ path: string; pubkey: string }>;
  if (keys.length !== 2) throw new Error(`expected 2 solana keys, got ${keys.length}`);
  for (const k of keys) {
    const decoded = base58Decode(k.pubkey);
    if (decoded.length !== 32) throw new Error(`solana pubkey not 32 bytes: ${k.pubkey}`);
  }

  await call("DELETE", `${MOUNT}/hd/seed`);
});

await run("unknown chain: POST accounts/dogecoin → rejected", async () => {
  try {
    await call("POST", `${MOUNT}/accounts/dogecoin`, {});
  } catch {
    return; // expected
  }
  throw new Error("expected dogecoin to be rejected");
});

// ---- Summary ----

const failed = results.filter((r) => !r.ok).length;
console.log(`\n${results.length - failed}/${results.length} passed${failed ? `, ${failed} failed` : ""}`);
process.exit(failed === 0 ? 0 : 1);
