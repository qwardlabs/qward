// Qward engine: one entry point that scans any address on EVM chains, Bitcoin or Solana.

import { BTC_API, EVM_CHAINS, SOL_RPCS, type EvmChain } from "./chains.ts";
import { btcType, scanBtc } from "./btc.ts";
import { scanEvm } from "./evm.ts";
import { grade, overall } from "./score.ts";
import { isSolanaAddress, scanSolana } from "./solana.ts";
import type { ChainFamily, ScanResult } from "./types.ts";

export * from "./types.ts";
export { EVM_CHAINS, BTC_API, SOL_RPCS } from "./chains.ts";
export type { EvmChain } from "./chains.ts";
export { analyzeBytecode } from "./evm.ts";
export { btcType } from "./btc.ts";
export { isOnCurve, isSolanaAddress, base58Decode } from "./solana.ts";

export interface ScanOptions {
  evmChains?: EvmChain[];
  btcApi?: string;
  /** Tried in order until one answers. */
  solRpcs?: string[];
}

export function detect(input: string): ChainFamily | null {
  const s = input.trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) return "evm";
  if (btcType(s)) return "btc";
  if (isSolanaAddress(s)) return "sol";
  return null;
}

export async function scan(input: string, opts: ScanOptions = {}): Promise<ScanResult> {
  const address = input.trim();
  const family = detect(address);
  if (!family) throw new Error("Not an EVM (0x…), Bitcoin or Solana address");
  const reports =
    family === "evm"
      ? await Promise.all((opts.evmChains ?? EVM_CHAINS).map((c) => scanEvm(c, address)))
      : family === "btc"
        ? [await scanBtc(address, opts.btcApi ?? BTC_API)]
        : [await scanSolanaAny(address, opts.solRpcs ?? SOL_RPCS)];
  const score = overall(reports);
  return { input: address, family, reports, score, grade: grade(score), scannedAt: new Date().toISOString() };
}

async function scanSolanaAny(address: string, urls: string[]) {
  let last = await scanSolana(address, urls[0]);
  for (const url of urls.slice(1)) {
    if (!last.error || last.error === "Not a Solana address") break;
    last = await scanSolana(address, url);
  }
  return last;
}
