// EVM adapter: EOAs, EIP-7702 delegations, proxies, Ownable admins, Safe multisigs, Qward PQ accounts.

import type { EvmChain } from "./chains.ts";
import { rpc } from "./net.ts";
import { scoreFindings } from "./score.ts";
import type { ChainReport, Finding, Step } from "./types.ts";

const EIP1967_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
// Pre-EIP-1967 ZeppelinOS proxies (e.g. USDC on Ethereum).
const ZOS_IMPL = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const ZOS_ADMIN = "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";

/** 4-byte selectors (cast sig). */
export const SEL = {
  owner: "8da5cb5b",
  getOwners: "a0e67e2b",
  getThreshold: "e75235b8",
  pkHash: "3dea5476", // QwardAccount
  SEED: "0edc4737", // QwardAccount
  commitments: "e8fcf723", // QwardVault
  permit: "d505accf", // EIP-2612
  domainSeparator: "3644e515", // EIP-712
} as const;

const MAX_OWNER_CHECKS = 10;

export interface BytecodeInfo {
  size: number;
  selectors: Set<string>;
  /** Heuristic: a STATICCALL to precompile 0x01 (ecrecover) shortly after PUSH1 0x01. */
  ecrecover: boolean;
  /** EIP-1167 minimal proxy target, if any. */
  minimalProxyTarget: string | null;
}

/** Walks the bytecode skipping PUSH data. Collects PUSH4 constants (function selectors in the dispatcher). */
export function analyzeBytecode(code: string): BytecodeInfo {
  const hex = code.startsWith("0x") ? code.slice(2) : code;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);

  const m = /^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3/i.exec(hex);
  const selectors = new Set<string>();
  let ecrecover = false;
  let op = 0; // opcode counter
  let lastPushOne = -100;
  for (let i = 0; i < bytes.length; ) {
    const b = bytes[i];
    if (b >= 0x60 && b <= 0x7f) {
      const n = b - 0x5f;
      if (n === 4 && i + 4 < bytes.length) selectors.add(hex.slice((i + 1) * 2, (i + 5) * 2).toLowerCase());
      if (n === 1 && bytes[i + 1] === 0x01) lastPushOne = op;
      i += n + 1;
    } else {
      if (b === 0xfa && op - lastPushOne <= 3) ecrecover = true;
      i += 1;
    }
    op++;
  }
  return { size: bytes.length, selectors, ecrecover, minimalProxyTarget: m ? `0x${m[1]}` : null };
}

const wordToAddress = (w: string | null) => {
  if (!w || w.length < 66) return null;
  const a = `0x${w.slice(-40)}`;
  return /^0x0{40}$/.test(a) ? null : a;
};

async function call(url: string, to: string, data: string): Promise<string | null> {
  try {
    const r = await rpc<string>(url, "eth_call", [{ to, data }, "latest"]);
    return r && r !== "0x" ? r : null;
  } catch {
    return null;
  }
}

function decodeAddressArray(ret: string | null): string[] {
  if (!ret) return [];
  const h = ret.slice(2);
  const word = (i: number) => h.slice(i * 64, (i + 1) * 64);
  try {
    const offset = Number(BigInt(`0x${word(0)}`)) / 32;
    const len = Number(BigInt(`0x${word(offset)}`));
    if (len > 100) return [];
    return Array.from({ length: len }, (_, k) => `0x${word(offset + 1 + k).slice(24)}`);
  } catch {
    return [];
  }
}

const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;
const toNum = (hex: string) => Number(BigInt(hex));
const toEth = (hex: string) => Number(BigInt(hex) / 10n ** 12n) / 1e6;

interface KeyState {
  isContract: boolean;
  nonce: number;
}

async function keyState(url: string, a: string): Promise<KeyState> {
  const [code, nonce] = await Promise.all([
    rpc<string>(url, "eth_getCode", [a, "latest"]),
    rpc<string>(url, "eth_getTransactionCount", [a, "latest"]),
  ]);
  return { isContract: code !== "0x" && !code.startsWith("0xef0100"), nonce: toNum(nonce) };
}

const PLAN_EOA: Step[] = [
  {
    title: "Create a Qward PQ account on this chain",
    detail: "A contract wallet that only accepts one-time hash-based (Winternitz) signatures. No ECDSA key controls it.",
  },
  {
    title: "Move funds from the exposed address",
    detail: "This is the last ECDSA signature you need. After that the funds answer to the hash-based key.",
  },
  {
    title: "Give AI agents an allowance, not your key",
    detail: "Agents get a per-day spending limit from the PQ account. A stolen agent key loses at most one day's allowance.",
  },
];

export async function scanEvm(chain: EvmChain, address: string): Promise<ChainReport> {
  const base: ChainReport = {
    chain: `evm:${chain.id}`,
    chainName: chain.name,
    family: "evm",
    level: "protect",
    address,
    kind: "EOA",
    active: false,
    keyExposed: null,
    score: 0,
    findings: [],
    assets: [],
    plan: [],
    explorer: `${chain.explorer}/address/${address}`,
  };
  const url = chain.rpc;
  try {
    const [code, nonceHex, balHex] = await Promise.all([
      rpc<string>(url, "eth_getCode", [address, "latest"]),
      rpc<string>(url, "eth_getTransactionCount", [address, "latest"]),
      rpc<string>(url, "eth_getBalance", [address, "latest"]),
    ]);
    const nonce = toNum(nonceHex);
    const bal = toEth(balHex);
    const f: Finding[] = [];
    base.assets = bal > 0 ? [{ symbol: chain.native, amount: bal }] : [];

    if (code === "0x" || code.startsWith("0xef0100")) {
      // ---------------------------------------------------------------- EOA (maybe 7702-delegated)
      base.active = nonce > 0 || bal > 0;
      base.keyExposed = nonce > 0 || code.startsWith("0xef0100");
      if (code.startsWith("0xef0100")) {
        base.kind = "EOA (EIP-7702 delegated)";
        f.push({
          id: "evm.7702",
          severity: "high",
          title: "EIP-7702 delegation still answers to the ECDSA key",
          detail: `Delegated to ${short(`0x${code.slice(8, 48)}`)}. The EOA's ECDSA key can always re-delegate or sign directly.`,
        });
      }
      if (nonce > 0 && bal > 0) {
        f.push({
          id: "evm.eoa.exposed_funded",
          severity: "critical",
          title: "Public key is on-chain and the address holds funds",
          detail: `This address sent ${nonce} transaction(s), so its ECDSA (secp256k1) public key can be recovered from any of them. A future quantum computer running Shor's algorithm could derive the private key.`,
        });
      } else if (nonce > 0) {
        f.push({
          id: "evm.eoa.exposed_empty",
          severity: "medium",
          title: "Public key is on-chain (no native balance)",
          detail: "Anything sent here later, including tokens and approvals it still has, is guarded by an exposed key.",
        });
      } else if (bal > 0) {
        f.push({
          id: "evm.eoa.hidden",
          severity: "low",
          title: "Public key not revealed yet",
          detail: "Only the address hash is public. Your first outgoing transaction reveals the key, so make it the move into a PQ account.",
        });
      }
      base.plan = PLAN_EOA;
    } else {
      // ---------------------------------------------------------------- contract
      base.active = true;
      base.keyExposed = null;
      let info = analyzeBytecode(code);
      const slot = (s: string) => rpc<string>(url, "eth_getStorageAt", [address, s, "latest"]).catch(() => null);
      const [implWord, adminWord, zImpl, zAdmin] = await Promise.all([
        slot(EIP1967_IMPL),
        slot(EIP1967_ADMIN),
        slot(ZOS_IMPL),
        slot(ZOS_ADMIN),
      ]);
      const impl = wordToAddress(implWord) ?? wordToAddress(zImpl) ?? info.minimalProxyTarget;
      if (impl) {
        const implCode = await rpc<string>(url, "eth_getCode", [impl, "latest"]).catch(() => "0x");
        if (implCode !== "0x") info = analyzeBytecode(implCode);
        base.kind = "Proxy contract";
      } else {
        base.kind = "Contract";
      }

      if (info.selectors.has(SEL.pkHash) && info.selectors.has(SEL.SEED)) {
        base.kind = "Qward PQ account";
        f.push({
          id: "evm.pq_account",
          severity: "good",
          title: "Controlled by a hash-based (Winternitz) key",
          detail: "No ECDSA key can move these funds. Check that any guardian or allowance spender is set as you expect.",
        });
        base.level = "protect";
        base.findings = f;
        base.score = scoreFindings(f);
        return base;
      }
      if (info.selectors.has(SEL.commitments)) {
        f.push({
          id: "evm.hash_commitment_vault",
          severity: "info",
          title: "Hash-commitment vault",
          detail: "Withdrawals need a keccak256 preimage besides the depositor's ECDSA key.",
        });
      }

      const adminProxy = wordToAddress(adminWord) ?? wordToAddress(zAdmin);
      const owner = wordToAddress(await call(url, address, `0x${SEL.owner}`));
      const safeOwners = decodeAddressArray(await call(url, address, `0x${SEL.getOwners}`));

      for (const [role, who] of [
        ["Proxy admin", adminProxy],
        ["owner()", owner],
      ] as const) {
        if (!who) continue;
        const ks = await keyState(url, who).catch(() => null);
        if (!ks) continue;
        if (!ks.isContract) {
          f.push({
            id: `evm.admin_eoa.${role}`,
            severity: ks.nonce > 0 ? "critical" : "high",
            title: `${role} is a single ECDSA key${ks.nonce > 0 ? " with an exposed public key" : ""}`,
            detail: `${short(who)} can control this contract${impl && role === "Proxy admin" ? " and replace its code" : ""}. One broken key = the whole protocol.`,
          });
        } else {
          const nested = decodeAddressArray(await call(url, who, `0x${SEL.getOwners}`));
          if (nested.length) safeOwners.push(...nested);
          f.push({
            id: `evm.admin_contract.${role}`,
            severity: "info",
            title: `${role} is a contract`,
            detail: `${short(who)}${nested.length ? ` is a multisig with ${nested.length} owners` : ""}.`,
          });
        }
      }

      if (safeOwners.length) {
        if (!owner && !adminProxy) base.kind = "Safe multisig";
        const states = await Promise.all(
          safeOwners.slice(0, MAX_OWNER_CHECKS).map((o) => keyState(url, o).catch(() => null))
        );
        const eoas = states.filter((s) => s && !s.isContract) as KeyState[];
        const exposed = eoas.filter((s) => s.nonce > 0).length;
        const thrRet = await call(url, address, `0x${SEL.getThreshold}`);
        const thr = thrRet ? toNum(thrRet.slice(0, 66)) : null;
        if (eoas.length) {
          f.push({
            id: "evm.safe.ecdsa_owners",
            severity: thr !== null && exposed >= thr ? "high" : "medium",
            title: `Multisig owners are ECDSA keys (${exposed}/${eoas.length} exposed${thr ? `, threshold ${thr}` : ""})`,
            detail: "A multisig spreads trust across people but every signer is still secp256k1. Quantum risk is per key, not per person.",
          });
        }
      }

      if (info.ecrecover)
        f.push({
          id: "evm.ecrecover",
          severity: "medium",
          title: "Verifies ECDSA signatures on-chain (ecrecover)",
          detail: "Some function trusts a secp256k1 signature (heuristic bytecode match). Check what it authorizes.",
        });
      if (info.selectors.has(SEL.permit))
        f.push({
          id: "evm.permit",
          severity: "medium",
          title: "EIP-2612 permit: approvals by off-chain signature",
          detail: "Holders can grant allowances with an ECDSA signature. Whoever can forge one can approve themselves.",
        });
      else if (info.selectors.has(SEL.domainSeparator))
        f.push({
          id: "evm.eip712",
          severity: "low",
          title: "Uses EIP-712 typed signatures",
          detail: "Off-chain ECDSA signatures are accepted for some action.",
        });
      if (!f.length)
        f.push({
          id: "evm.contract.clean",
          severity: "info",
          title: "No ECDSA admin or signature path found",
          detail: "Nothing obvious in this scan. It does not replace a code review.",
        });
      base.plan = [
        {
          title: "Move admin roles to a PQ-controlled account",
          detail: "Owner and proxy admin should be a Qward PQ account (or a timelock it controls), not an EOA.",
        },
        {
          title: "Plan a signature migration",
          detail: "Paths that accept ecrecover / permit need a way to switch to hash-based or PQ signatures later.",
        },
      ];
    }
    base.findings = f;
    base.score = scoreFindings(f);
    return base;
  } catch (e) {
    return { ...base, error: (e as Error).message };
  }
}
