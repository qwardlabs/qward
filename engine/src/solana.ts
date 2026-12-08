// Solana adapter (level: protect, vault program in solana/). On Solana the address IS the Ed25519 public key,
// so every wallet's key is public from day one. Shor's algorithm breaks Ed25519 just like secp256k1.
// Program-derived addresses (PDAs) are off the curve: no private key exists for them.

import { rpc } from "./net.ts";
import { scoreFindings } from "./score.ts";
import type { Asset, ChainReport, Finding } from "./types.ts";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function base58Decode(s: string): Uint8Array | null {
  let n = 0n;
  for (const ch of s) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) return null;
    n = n * 58n + BigInt(v);
  }
  const out: number[] = [];
  while (n > 0n) {
    out.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const ch of s) {
    if (ch !== "1") break;
    out.unshift(0);
  }
  return new Uint8Array(out);
}

export function isSolanaAddress(s: string): boolean {
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)) return false;
  return base58Decode(s)?.length === 32;
}

// ---------------------------------------------------------------- ed25519 on-curve check (decompression)
const P = 2n ** 255n - 19n;
const mod = (a: bigint) => ((a % P) + P) % P;
function pow(b: bigint, e: bigint): bigint {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return r;
}
const inv = (a: bigint) => pow(a, P - 2n);
const D = mod(-121665n * inv(121666n));

/** True if the 32 bytes decode to a point on the Ed25519 curve (so a private key may exist). */
export function isOnCurve(key: Uint8Array): boolean {
  if (key.length !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? key[i] & 0x7f : key[i]);
  const sign = key[31] >> 7;
  if (y >= P) return false;
  const y2 = mod(y * y);
  const x2 = mod((y2 - 1n) * inv(mod(D * y2 + 1n)));
  if (x2 === 0n) return sign === 0;
  return pow(x2, (P - 1n) / 2n) === 1n;
}

// ---------------------------------------------------------------- scan
const TOKEN_PROGRAMS = ["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"];

interface AccountInfo {
  lamports: number;
  owner: string;
  executable: boolean;
  data: { parsed?: { type?: string; info?: Record<string, unknown> } } | unknown;
}
interface TokenAccount {
  account: { data: { parsed: { info: { mint: string; tokenAmount: { uiAmount: number | null } } } } };
}

const short = (a: string) => `${a.slice(0, 4)}…${a.slice(-4)}`;

export async function scanSolana(address: string, url: string): Promise<ChainReport> {
  const base: ChainReport = {
    chain: "sol",
    chainName: "Solana",
    family: "sol",
    level: "protect",
    address,
    kind: "Wallet (Ed25519)",
    active: false,
    keyExposed: null,
    score: 0,
    findings: [],
    assets: [],
    plan: [
      {
        title: "Move funds into a Qward Winternitz vault",
        detail: "A Solana program that releases funds only with a one-time hash-based signature (solana/ in this repo, not deployed yet).",
      },
      {
        title: "Keep only spending money in the Ed25519 wallet",
        detail: "Every Solana wallet's public key is its address. Treat it like a hot wallet.",
      },
    ],
    explorer: `https://solscan.io/account/${address}`,
  };
  const key = base58Decode(address);
  if (!key || key.length !== 32) return { ...base, error: "Not a Solana address" };
  try {
    const [acct, sigs, ...tokenLists] = await Promise.all([
      rpc<{ value: AccountInfo | null }>(url, "getAccountInfo", [address, { encoding: "jsonParsed" }]),
      rpc<unknown[]>(url, "getSignaturesForAddress", [address, { limit: 1 }]),
      ...TOKEN_PROGRAMS.map((programId) =>
        rpc<{ value: TokenAccount[] }>(url, "getTokenAccountsByOwner", [
          address,
          { programId },
          { encoding: "jsonParsed" },
        ]).catch(() => ({ value: [] as TokenAccount[] }))
      ),
    ]);
    const a = acct.value;
    const sol = (a?.lamports ?? 0) / 1e9;
    const tokens = tokenLists
      .flatMap((l) => l.value)
      .map((t) => t.account.data.parsed.info)
      .filter((i) => (i.tokenAmount.uiAmount ?? 0) > 0);
    const assets: Asset[] = sol > 0 ? [{ symbol: "SOL", amount: sol }] : [];
    for (const t of tokens.slice(0, 8)) assets.push({ symbol: short(t.mint), amount: t.tokenAmount.uiAmount ?? 0 });
    base.assets = assets;
    base.active = !!a || sigs.length > 0;
    const f: Finding[] = [];
    const onCurve = isOnCurve(key);

    if (a?.executable) {
      base.kind = "Program";
      base.keyExposed = null;
      const pd = (a.data as AccountInfo["data"] & { parsed?: { info?: { programData?: string } } }).parsed?.info
        ?.programData;
      if (pd) {
        const pdi = await rpc<{ value: AccountInfo | null }>(url, "getAccountInfo", [pd, { encoding: "jsonParsed" }]);
        const auth = (pdi.value?.data as { parsed?: { info?: { authority?: string | null } } })?.parsed?.info?.authority;
        f.push(
          auth
            ? {
                id: "sol.program.upgradeable",
                severity: "high",
                title: "Program is upgradeable by one Ed25519 key",
                detail: `Upgrade authority ${short(auth)} can replace the program's code.`,
              }
            : {
                id: "sol.program.immutable",
                severity: "good",
                title: "Program is immutable",
                detail: "No upgrade authority: no key can change the code.",
              }
        );
      }
      base.plan = [
        {
          title: "Put the upgrade authority behind a PQ vault or make the program immutable",
          detail: "A single Ed25519 upgrade key is the weakest link of the program.",
        },
      ];
    } else if (!onCurve) {
      base.kind = "Program-derived address (PDA)";
      base.keyExposed = false;
      f.push({
        id: "sol.pda",
        severity: "good",
        title: "No private key exists for this address",
        detail: `It is off the Ed25519 curve and controlled by program ${a ? short(a.owner) : "(unknown)"}. Check who controls that program.`,
      });
      base.plan = [];
    } else {
      base.keyExposed = true;
      if (assets.length)
        f.push({
          id: "sol.wallet.funded",
          severity: "high",
          title: "Address = public key, and it holds funds",
          detail: "Solana addresses are Ed25519 public keys, visible from the first deposit. A quantum computer running Shor's algorithm could derive the private key.",
        });
      else if (base.active)
        f.push({
          id: "sol.wallet.empty",
          severity: "low",
          title: "Address = public key (empty)",
          detail: "Nothing at risk right now.",
        });
      if (a && a.owner !== "11111111111111111111111111111111")
        f.push({
          id: "sol.wallet.owner",
          severity: "info",
          title: "Account is owned by a program",
          detail: `Owner program ${short(a.owner)}.`,
        });
    }
    base.findings = f;
    base.score = scoreFindings(f);
    return base;
  } catch (e) {
    return { ...base, error: (e as Error).message };
  }
}
