// Shared types for the multi-chain quantum exposure engine.

export type ChainFamily = "evm" | "btc" | "sol";

/**
 * What Qward can do on a chain:
 * - protect:  a post-quantum (hash-based) vault/account can hold the funds on this chain
 * - mitigate: the chain cannot verify post-quantum signatures yet; we score, advise and prepare migration
 * - monitor:  scan and alert only
 */
export type Level = "protect" | "mitigate" | "monitor";

export type Severity = "critical" | "high" | "medium" | "low" | "info" | "good";

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  detail: string;
}

export interface Asset {
  symbol: string;
  amount: number;
  usd?: number;
}

export interface Step {
  title: string;
  detail: string;
}

export interface ChainReport {
  /** Stable id, e.g. "evm:4663", "btc", "sol". */
  chain: string;
  chainName: string;
  family: ChainFamily;
  level: Level;
  address: string;
  /** "EOA", "Contract", "Safe multisig", "Qward PQ account", "P2WPKH", "Wallet (Ed25519)", ... */
  kind: string;
  /** Any history, balance or code on this chain. */
  active: boolean;
  /** Whether the public key that controls this address is already visible on-chain. null = not applicable/unknown. */
  keyExposed: boolean | null;
  /** 0 = nothing quantum-exposed, 100 = most exposed. */
  score: number;
  findings: Finding[];
  assets: Asset[];
  plan: Step[];
  explorer?: string;
  error?: string;
}

export interface ScanResult {
  input: string;
  family: ChainFamily;
  reports: ChainReport[];
  /** Worst score over active chains. */
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  scannedAt: string;
}
