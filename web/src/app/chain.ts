// Network layer: reads (status, activity) over the public RPC and the two-step withdrawal over a wallet.
// Every write is simulated first, so a revert is explained before the wallet asks for a signature.

import {
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type WalletClient,
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  decodeEventLog,
  defineChain,
  getAddress,
  http,
  zeroAddress,
} from "viem";
import { ERROR_TEXT, VAULT_ABI, ZERO32, commitment, formatEth, intentHash, recordParams, type RecordFile } from "./core";

// Robinhood Chain mainnet. The VITE_TEST_* variables exist only for testing the UI against a local anvil node
// (scripts/web-ui-anvil.md); production builds never set them.
export const VAULT: Address = getAddress(import.meta.env.VITE_TEST_VAULT ?? "0x692a9e52c14Eab358a51712CCb8188e132bba3E7");
export const DEPLOY_BLOCK = BigInt(import.meta.env.VITE_TEST_DEPLOY_BLOCK ?? "133202900");
export const EXPLORER = import.meta.env.VITE_TEST_EXPLORER ?? "https://robinhoodchain.blockscout.com";

export const robinhood: Chain = defineChain({
  id: Number(import.meta.env.VITE_TEST_CHAIN_ID ?? 4663),
  name: import.meta.env.VITE_TEST_CHAIN_ID ? "anvil (test)" : "Robinhood Chain",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: [import.meta.env.VITE_TEST_RPC ?? "https://rpc.mainnet.chain.robinhood.com"] } },
  blockExplorers: { default: { name: "Blockscout", url: EXPLORER } },
});

export const publicClient: PublicClient = createPublicClient({ chain: robinhood, transport: http(undefined, { batch: true, retryCount: 2 }) });

export const txUrl = (h: string) => `${EXPLORER}/tx/${h}`;
export const addrUrl = (a: string) => `${EXPLORER}/address/${a}`;

// ---------------------------------------------------------------------------- errors

/** Turns any viem / wallet error into one readable sentence. */
export function explain(e: unknown): string {
  if (e instanceof BaseError) {
    const revert = e.walk((x) => x instanceof ContractFunctionRevertedError);
    if (revert instanceof ContractFunctionRevertedError) {
      const name = revert.data?.errorName;
      if (name && ERROR_TEXT[name]) {
        if (name === "AnnouncementPending" && revert.data?.args?.[0] !== undefined) {
          const t = new Date(Number(revert.data.args[0] as bigint) * 1000);
          return `${ERROR_TEXT[name]} It can be replaced after ${t.toLocaleString()}.`;
        }
        return ERROR_TEXT[name];
      }
      if (revert.reason) return revert.reason;
    }
    const code = (e.walk((x) => typeof (x as { code?: unknown }).code === "number") as { code?: number } | null)?.code;
    if (code === 4001) return "Request rejected in the wallet.";
    return e.shortMessage || e.message;
  }
  if (e && typeof e === "object" && (e as { code?: number }).code === 4001) return "Request rejected in the wallet.";
  return e instanceof Error ? e.message : String(e);
}

// ---------------------------------------------------------------------------- status

export interface VaultStatus {
  depositor: Address;
  commitment: Hex;
  nonce: bigint;
  balance: bigint;
  activeAssets: bigint;
  intent: { hash: Hex; blockNumber: bigint; timestamp: bigint } | null;
  ttl: bigint;
  block: bigint;
}

export async function readStatus(depositor: Address, client: PublicClient = publicClient, vault: Address = VAULT): Promise<VaultStatus> {
  const c = { address: vault, abi: VAULT_ABI } as const;
  const [cm, nonce, balance, active, it, ttl, block] = await Promise.all([
    client.readContract({ ...c, functionName: "commitments", args: [depositor] }),
    client.readContract({ ...c, functionName: "nonces", args: [depositor] }),
    client.readContract({ ...c, functionName: "balances", args: [depositor, zeroAddress] }),
    client.readContract({ ...c, functionName: "activeAssetCount", args: [depositor] }),
    client.readContract({ ...c, functionName: "intents", args: [depositor] }),
    client.readContract({ ...c, functionName: "INTENT_TTL" }),
    client.getBlockNumber(),
  ]);
  const [hash, blockNumber, timestamp] = it;
  return {
    depositor,
    commitment: cm,
    nonce,
    balance,
    activeAssets: active,
    intent: hash === ZERO32 ? null : { hash, blockNumber, timestamp },
    ttl,
    block,
  };
}

export interface RecordCheck {
  chain: boolean;
  vault: boolean;
  commitment: boolean;
  nonce: boolean;
  balance: boolean;
  ready: boolean;
}

/** Same checks as `qward status --record`. */
export function checkRecord(r: RecordFile, s: VaultStatus, chainId = robinhood.id, vault: Address = VAULT): RecordCheck {
  const chain = r.chain_id === chainId;
  const v = getAddress(r.vault) === vault;
  const cm = r.commitment === s.commitment.toLowerCase();
  const n = BigInt(r.nonce) === s.nonce;
  const b = s.balance >= BigInt(r.amount);
  return { chain, vault: v, commitment: cm, nonce: n, balance: b, ready: chain && v && cm && n && b };
}

// ---------------------------------------------------------------------------- activity

export type Activity =
  | { kind: "deposit"; depositor: Address; amount: bigint; asset: Address }
  | { kind: "announce"; depositor: Address; intent: Hex; nonce: bigint }
  | { kind: "withdraw"; depositor: Address; recipient: Address; amount: bigint; asset: Address; nonce: bigint }
  | { kind: "commitment"; depositor: Address; next: Hex; nonce: bigint };

export type ActivityItem = Activity & { block: bigint; tx: Hex; logIndex: number };

/** Vault events from `fromBlock` to the head, newest first. Optionally only one depositor. */
export async function readActivity(
  opts: { depositor?: Address; fromBlock?: bigint; chunk?: bigint } = {},
  client: PublicClient = publicClient,
  vault: Address = VAULT,
): Promise<ActivityItem[]> {
  const head = await client.getBlockNumber();
  const chunk = opts.chunk ?? 2_000_000n;
  const out: ActivityItem[] = [];
  for (let from = opts.fromBlock ?? DEPLOY_BLOCK; from <= head; from += chunk) {
    const to = from + chunk - 1n < head ? from + chunk - 1n : head;
    const logs = await client.getLogs({
      address: vault,
      fromBlock: from,
      toBlock: to,
    });
    for (const log of logs) {
      let ev;
      try {
        ev = decodeEventLog({ abi: VAULT_ABI, data: log.data, topics: log.topics });
      } catch {
        continue;
      }
      const base = { block: log.blockNumber ?? 0n, tx: log.transactionHash ?? ZERO32, logIndex: log.logIndex ?? 0 };
      const a = ev.args as Record<string, unknown>;
      const depositor = a.depositor as Address;
      if (opts.depositor && depositor.toLowerCase() !== opts.depositor.toLowerCase()) continue;
      if (ev.eventName === "Deposited") out.push({ ...base, kind: "deposit", depositor, amount: a.amount as bigint, asset: a.asset as Address });
      else if (ev.eventName === "WithdrawalAnnounced") out.push({ ...base, kind: "announce", depositor, intent: a.intent as Hex, nonce: a.nonce as bigint });
      else if (ev.eventName === "Withdrawn")
        out.push({ ...base, kind: "withdraw", depositor, recipient: a.recipient as Address, amount: a.amount as bigint, asset: a.asset as Address, nonce: a.nonce as bigint });
      else if (ev.eventName === "CommitmentUpdated") out.push({ ...base, kind: "commitment", depositor, next: a.next as Hex, nonce: a.nonce as bigint });
    }
  }
  return out.sort((x, y) => (x.block === y.block ? y.logIndex - x.logIndex : y.block > x.block ? 1 : -1));
}

// ---------------------------------------------------------------------------- writes

interface Writer {
  wallet: WalletClient;
  account: Address;
  client?: PublicClient;
  vault?: Address;
}

async function send(
  w: Writer,
  functionName: "depositAndCommit" | "deposit" | "announceWithdrawal" | "withdrawWithSecret",
  args: readonly unknown[],
  value?: bigint,
): Promise<Hex> {
  const client = w.client ?? publicClient;
  const { request } = await client.simulateContract({
    address: w.vault ?? VAULT,
    abi: VAULT_ABI,
    functionName,
    // viem's overloads are keyed by function name; the args were built for that name above.
    args: args as never,
    account: w.account,
    value,
  } as never);
  return w.wallet.writeContract({ ...(request as object), account: w.account, chain: w.wallet.chain } as never);
}

export async function waitTx(hash: Hex, client: PublicClient = publicClient) {
  const r = await client.waitForTransactionReceipt({ hash, timeout: 180_000 });
  if (r.status !== "success") throw new Error(`Transaction ${hash} reverted.`);
  return r;
}

/** First deposit: sets the commitment and funds it in one transaction. */
export const depositAndCommit = (w: Writer, c: Hex, value: bigint) => send(w, "depositAndCommit", [c], value);

/** Top-up: only accepted while the active commitment equals `expected`. */
export const topUp = (w: Writer, expected: Hex, value: bigint) => send(w, "deposit", [expected], value);

export interface Withdrawal {
  salt: Hex;
  record: RecordFile;
  next: Hex; // next commitment, or ZERO32 to close
}

export function withdrawalIntent(x: Withdrawal): Hex {
  const p = recordParams(x.record);
  return intentHash(x.salt, p.recipient, p.amount, null, x.next, p.nonce);
}

export const announce = (w: Writer, x: Withdrawal) => send(w, "announceWithdrawal", [withdrawalIntent(x)]);

export function reveal(w: Writer, x: Withdrawal) {
  const p = recordParams(x.record);
  if (commitment(p, x.salt) !== x.record.commitment) throw new Error("Record salt does not match its commitment.");
  return send(w, "withdrawWithSecret", [x.salt, p.recipient, p.amount, x.next]);
}

/** Resolves once the chain is past `block` (the reveal must be in a later block than the announcement). */
export async function waitPastBlock(block: bigint, client: PublicClient = publicClient, pollMs = 1500) {
  for (;;) {
    if ((await client.getBlockNumber()) > block) return;
    await new Promise((r) => setTimeout(r, pollMs));
  }
}

/** Plain-words description of a vault call, shown before the wallet asks for a signature (same wording as `qward explain`). */
export function describeCall(fn: "depositAndCommit" | "deposit" | "announceWithdrawal" | "withdrawWithSecret", args: readonly unknown[], value = 0n): string {
  const eth = (v: bigint) => `${formatEth(v, 18)} ETH`;
  const h = (x: unknown) => `${String(x).slice(0, 10)}…`;
  switch (fn) {
    case "depositAndCommit":
      return `Deposit ${eth(value)} into the vault and set your first commitment ${h(args[0])}.`;
    case "deposit":
      return `Top up ${eth(value)} under your current commitment ${h(args[0])}.`;
    case "announceWithdrawal":
      return `Announce a withdrawal (step 1), intent ${h(args[0])}. It cannot be replaced for 24 hours.`;
    case "withdrawWithSecret":
      return `Withdraw ${eth(args[2] as bigint)} to ${String(args[1])} (step 2) and ${args[3] === ZERO32 ? "close the account" : `rotate to commitment ${h(args[3])}`}. This reveals the record's secret salt.`;
  }
}
