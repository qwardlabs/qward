// Bitcoin adapter (level: mitigate). Bitcoin Script cannot verify a post-quantum signature today, so no vault
// can lock BTC under a PQ key. The engine shows which coins sit behind a public key and how to reduce exposure
// until a post-quantum output type is activated (see BIP-360 and follow-ups).

import { fetchJson } from "./net.ts";
import { scoreFindings } from "./score.ts";
import type { ChainReport, Finding, Step } from "./types.ts";

export type BtcType = "P2PKH" | "P2SH" | "P2WPKH" | "P2WSH" | "P2TR";

const B58 = "[1-9A-HJ-NP-Za-km-z]";
const B32 = "[02-9ac-hj-np-z]";

export function btcType(address: string): { type: BtcType; testnet: boolean } | null {
  const a = address.trim();
  const lower = a.toLowerCase();
  const seg = new RegExp(`^(bc1|tb1)([qp])(${B32}+)$`).exec(lower);
  if (seg && (a === lower || a === a.toUpperCase())) {
    const testnet = seg[1] === "tb1";
    if (seg[2] === "p" && seg[3].length === 58) return { type: "P2TR", testnet };
    if (seg[2] === "q" && seg[3].length === 38) return { type: "P2WPKH", testnet };
    if (seg[2] === "q" && seg[3].length === 58) return { type: "P2WSH", testnet };
    return null;
  }
  if (new RegExp(`^1${B58}{25,33}$`).test(a)) return { type: "P2PKH", testnet: false };
  if (new RegExp(`^3${B58}{25,33}$`).test(a)) return { type: "P2SH", testnet: false };
  if (new RegExp(`^[mn]${B58}{25,33}$`).test(a)) return { type: "P2PKH", testnet: true };
  if (new RegExp(`^2${B58}{25,34}$`).test(a)) return { type: "P2SH", testnet: true };
  return null;
}

interface Stats {
  funded_txo_count: number;
  funded_txo_sum: number;
  spent_txo_count: number;
  spent_txo_sum: number;
  tx_count: number;
}
interface AddressInfo {
  chain_stats: Stats;
  mempool_stats: Stats;
}

const PLAN: Step[] = [
  {
    title: "Move coins off addresses that have already spent",
    detail: "Send the full balance to a fresh SegWit (bc1q…) address that has never sent a transaction. Its public key stays hidden behind a hash until you spend from it.",
  },
  {
    title: "Never reuse an address",
    detail: "Spend whole UTXOs and send change to a new address, so no coins are left behind a revealed key.",
  },
  {
    title: "Avoid Taproot for long-term cold storage, for now",
    detail: "A Taproot (bc1p…) output shows its public key from the moment it is funded.",
  },
  {
    title: "Get ready to migrate",
    detail: "When Bitcoin activates a post-quantum output type, Qward will alert you and prepare the move to it.",
  },
];

export async function scanBtc(address: string, api: string): Promise<ChainReport> {
  const t = btcType(address);
  const base: ChainReport = {
    chain: "btc",
    chainName: t?.testnet ? "Bitcoin testnet" : "Bitcoin",
    family: "btc",
    level: "mitigate",
    address,
    kind: t?.type ?? "Unknown",
    active: false,
    keyExposed: null,
    score: 0,
    findings: [],
    assets: [],
    plan: PLAN,
    explorer: `https://mempool.space/${t?.testnet ? "testnet4/" : ""}address/${address}`,
  };
  if (!t) return { ...base, error: "Not a Bitcoin address" };
  const root = t.testnet ? api.replace(/\/api$/, "/testnet4/api") : api;
  try {
    const [info, prices] = await Promise.all([
      fetchJson<AddressInfo>(`${root}/address/${address}`),
      t.testnet ? Promise.resolve(null) : fetchJson<{ USD: number }>(`${api}/v1/prices`).catch(() => null),
    ]);
    const c = info.chain_stats;
    const m = info.mempool_stats;
    const sats = c.funded_txo_sum - c.spent_txo_sum + m.funded_txo_sum - m.spent_txo_sum;
    const btc = sats / 1e8;
    const spent = c.spent_txo_count + m.spent_txo_count > 0;
    base.active = c.tx_count + m.tx_count > 0;
    base.assets = btc > 0 ? [{ symbol: "BTC", amount: btc, usd: prices ? btc * prices.USD : undefined }] : [];
    const f: Finding[] = [];

    if (t.type === "P2TR") {
      base.keyExposed = base.active;
      if (btc > 0)
        f.push({
          id: "btc.p2tr",
          severity: "high",
          title: "Taproot output shows its public key",
          detail: "A P2TR output contains the (tweaked) public key itself, so it is exposed from the moment it is funded, even before you spend.",
        });
    } else {
      base.keyExposed = spent;
      const what = t.type === "P2SH" || t.type === "P2WSH" ? "script (and the keys in it)" : "public key";
      if (spent && btc > 0)
        f.push({
          id: "btc.reused",
          severity: "critical",
          title: "Coins remain at an address whose key is public",
          detail: `This address already spent, so its ${what} is in the blockchain. The remaining ${btc} BTC is protected only by ECDSA/Schnorr.`,
        });
      else if (spent)
        f.push({
          id: "btc.spent_empty",
          severity: "low",
          title: "Address used and emptied",
          detail: `Its ${what} is public. Do not send anything here again.`,
        });
      else if (btc > 0)
        f.push({
          id: "btc.hidden",
          severity: "low",
          title: `Public key hidden behind a hash (${t.type})`,
          detail: "Good for now. When you spend, the key appears in the mempool: spend the whole balance at once and send change to a new address.",
        });
    }
    if (t.type === "P2PKH" && base.active)
      f.push({
        id: "btc.legacy",
        severity: "info",
        title: "Legacy address type",
        detail: "Same exposure rules as SegWit, higher fees. Prefer bc1q… for new coins.",
      });
    base.findings = f;
    base.score = scoreFindings(f);
    return base;
  } catch (e) {
    return { ...base, error: (e as Error).message };
  }
}
