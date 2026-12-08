// Core logic of the Qward web app. Pure functions only (no DOM, no network), so they are unit-tested
// against the Rust CLI and the Solidity contract. Must match cli/src/lib.rs byte for byte:
//
//   commitment = keccak256(abi.encodePacked(salt, depositor, recipient, amount, nonce, vault, chainId))   (188 bytes)
//   intent     = keccak256(abi.encode(salt, recipient, amount, token|0, nextCommitment, nonce))
//
// Records use the CLI's JSON format (version 1), so a record made here works with `qward` and back.

import { argon2idAsync } from "@noble/hashes/argon2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import {
  type Address,
  type Hex,
  bytesToHex,
  concatHex,
  encodeAbiParameters,
  getAddress,
  hexToBytes,
  isAddress,
  keccak256,
  numberToHex,
  parseAbi,
  zeroAddress,
} from "viem";

export const RECORD_VERSION = 1;
export const ZERO32: Hex = `0x${"00".repeat(32)}`;

// Argon2id parameters, identical to the CLI. Upper bounds for files read from disk.
export const KDF = { m: 64 * 1024, t: 3, p: 1 } as const;
export const KDF_MAX = { m: 512 * 1024, t: 10, p: 4 } as const;

export const VAULT_ABI = parseAbi([
  "function commitments(address) view returns (bytes32)",
  "function nonces(address) view returns (uint256)",
  "function balances(address, address) view returns (uint256)",
  "function activeAssetCount(address) view returns (uint256)",
  "function intents(address) view returns (bytes32 hash, uint64 blockNumber, uint64 timestamp)",
  "function INTENT_TTL() view returns (uint256)",
  "function setCommitment(bytes32 nextCommitment)",
  "function depositAndCommit(bytes32 nextCommitment) payable",
  "function deposit(bytes32 expectedCommitment) payable",
  "function announceWithdrawal(bytes32 intent)",
  "function withdrawWithSecret(bytes32 secretSalt, address recipient, uint256 amount, bytes32 nextCommitment)",
  "event CommitmentUpdated(address indexed depositor, bytes32 indexed previous, bytes32 indexed next, uint256 nonce)",
  "event Deposited(address indexed depositor, address indexed asset, uint256 amount)",
  "event WithdrawalAnnounced(address indexed depositor, bytes32 indexed intent, uint256 nonce)",
  "event Withdrawn(address indexed depositor, address indexed recipient, address indexed asset, uint256 amount, uint256 nonce)",
  "error ZeroAmount()",
  "error ZeroAddress()",
  "error ZeroCommitment()",
  "error CommitmentAlreadySet()",
  "error NoCommitment()",
  "error InvalidPreimage()",
  "error InsufficientBalance(uint256 available, uint256 requested)",
  "error CommitmentRequiredWhileFunded()",
  "error Reentrancy()",
  "error TransferFailed()",
  "error CommitmentMismatch()",
  "error ZeroIntent()",
  "error NoAnnouncement()",
  "error AnnouncementPending(uint256 replaceableAt)",
  "error AnnouncedThisBlock()",
  "error IntentMismatch()",
]);

/** Plain-language reason for every custom error (same wording as the CLI). */
export const ERROR_TEXT: Record<string, string> = {
  ZeroAmount: "Amount is zero.",
  ZeroAddress: "Token address is zero.",
  ZeroCommitment: "The new commitment is zero.",
  CommitmentAlreadySet: "A commitment is already active; it changes only through a withdrawal.",
  NoCommitment: "This address has no active commitment.",
  InvalidPreimage: "Salt and fields do not match the active commitment (wrong record, nonce or wallet?).",
  InsufficientBalance: "Vault balance is lower than the amount.",
  CommitmentRequiredWhileFunded: "Closing is only allowed when the withdrawal empties every balance.",
  Reentrancy: "Reentrant call.",
  TransferFailed: "The transfer to the recipient failed.",
  CommitmentMismatch: "The active commitment changed; reload the status.",
  ZeroIntent: "Intent is zero.",
  NoAnnouncement: "No announcement yet: send step 1 first.",
  AnnouncementPending: "Another announcement is pending and cannot be replaced yet.",
  AnnouncedThisBlock: "The announcement is in the latest block; wait for the next block.",
  IntentMismatch: "The pending announcement does not match this withdrawal.",
};

// ---------------------------------------------------------------------------- hashing

export interface CommitmentParams {
  depositor: Address;
  recipient: Address;
  amount: bigint;
  nonce: bigint;
  vault: Address;
  chainId: bigint;
}

const u256 = (v: bigint): Hex => {
  if (v < 0n || v >= 1n << 256n) throw new Error("value out of uint256 range");
  return numberToHex(v, { size: 32 });
};

/** abi.encodePacked(salt, depositor, recipient, amount, nonce, vault, chainId): 188 bytes. */
export function preimage(p: CommitmentParams, salt: Hex): Hex {
  if (hexToBytes(salt).length !== 32) throw new Error("salt must be 32 bytes");
  return concatHex([salt, p.depositor, p.recipient, u256(p.amount), u256(p.nonce), p.vault, u256(p.chainId)]);
}

export function commitment(p: CommitmentParams, salt: Hex): Hex {
  return keccak256(preimage(p, salt));
}

export function intentHash(
  salt: Hex,
  recipient: Address,
  amount: bigint,
  token: Address | null,
  nextCommitment: Hex,
  nonce: bigint,
): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "address" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" }, { type: "uint256" }],
      [salt, recipient, amount, token ?? zeroAddress, nextCommitment, nonce],
    ),
  );
}

export function randomSalt(): Hex {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  if (b.every((x) => x === 0)) throw new Error("random generator returned zero bytes");
  return bytesToHex(b);
}

// ---------------------------------------------------------------------------- records (CLI format)

export interface EncryptedSalt {
  kdf: string;
  m_cost_kib: number;
  t_cost: number;
  p_cost: number;
  kdf_salt: Hex;
  cipher: string;
  nonce: Hex;
  ciphertext: Hex;
}

/** Same field order and spelling as the Rust `Record` (serde). */
export interface RecordFile {
  version: number;
  chain_id: number;
  vault: Hex;
  depositor: Hex;
  recipient: Hex;
  token: Hex | null;
  amount: string;
  nonce: number;
  secret_salt?: Hex;
  encrypted_salt?: EncryptedSalt;
  commitment: Hex;
  created_at: number;
}

const lower = (a: Address): Hex => a.toLowerCase() as Hex;

export function newRecord(p: CommitmentParams, salt: Hex, createdAt = Math.floor(Date.now() / 1000)): RecordFile {
  return {
    version: RECORD_VERSION,
    chain_id: Number(p.chainId),
    vault: lower(p.vault),
    depositor: lower(p.depositor),
    recipient: lower(p.recipient),
    token: null,
    amount: p.amount.toString(),
    nonce: Number(p.nonce),
    secret_salt: salt.toLowerCase() as Hex,
    commitment: commitment(p, salt),
    created_at: createdAt,
  };
}

export function recordParams(r: RecordFile): CommitmentParams {
  return {
    depositor: getAddress(r.depositor),
    recipient: getAddress(r.recipient),
    amount: BigInt(r.amount),
    nonce: BigInt(r.nonce),
    vault: getAddress(r.vault),
    chainId: BigInt(r.chain_id),
  };
}

export const isEncrypted = (r: RecordFile) => !r.secret_salt && !!r.encrypted_salt;

/** Same name the CLI uses inside `.qward/records/`. */
export function recordFileName(r: RecordFile): string {
  return `${r.depositor.slice(2, 10)}-n${r.nonce}-${r.commitment.slice(2, 14)}.json`;
}

/** Serialises like the CLI (pretty JSON, fields in Rust order, empty salt fields left out). */
export function serializeRecord(r: RecordFile): string {
  const out: Record<string, unknown> = {
    version: r.version,
    chain_id: r.chain_id,
    vault: r.vault,
    depositor: r.depositor,
    recipient: r.recipient,
    token: r.token,
    amount: r.amount,
    nonce: r.nonce,
  };
  if (r.secret_salt) out.secret_salt = r.secret_salt;
  if (r.encrypted_salt) out.encrypted_salt = r.encrypted_salt;
  out.commitment = r.commitment;
  out.created_at = r.created_at;
  return JSON.stringify(out, null, 2) + "\n";
}

const isHex = (s: unknown, bytes?: number): s is Hex =>
  typeof s === "string" && /^0x[0-9a-fA-F]*$/.test(s) && s.length % 2 === 0 && (bytes === undefined || s.length === 2 + 2 * bytes);

/** Parses and checks a record file. Throws with a readable message on anything unexpected. */
export function parseRecord(text: string): RecordFile {
  let r: RecordFile;
  try {
    r = JSON.parse(text);
  } catch {
    throw new Error("Not a JSON file.");
  }
  if (!r || typeof r !== "object") throw new Error("Not a Qward record.");
  if (r.version !== RECORD_VERSION) throw new Error(`Unsupported record version ${r.version}.`);
  for (const k of ["vault", "depositor", "recipient"] as const) {
    if (!isAddress(r[k] ?? "", { strict: false })) throw new Error(`Record field "${k}" is not an address.`);
  }
  if (r.token !== null && r.token !== undefined) {
    throw new Error("This record is for an ERC-20 token. Token withdrawals are supported in the CLI only.");
  }
  if (!/^\d+$/.test(r.amount ?? "")) throw new Error("Record amount is not a number.");
  if (!Number.isSafeInteger(r.nonce) || r.nonce < 0) throw new Error("Record nonce is invalid.");
  if (!Number.isSafeInteger(r.chain_id)) throw new Error("Record chain id is invalid.");
  if (!isHex(r.commitment, 32)) throw new Error("Record commitment is invalid.");
  if (r.secret_salt) {
    if (!isHex(r.secret_salt, 32)) throw new Error("Record salt is invalid.");
    if (commitment(recordParams(r), r.secret_salt) !== r.commitment.toLowerCase())
      throw new Error("Record is inconsistent: the salt does not produce its commitment.");
  } else if (!r.encrypted_salt) {
    throw new Error("Record has no salt.");
  }
  r.token = null;
  r.commitment = r.commitment.toLowerCase() as Hex;
  return r;
}

// ---------------------------------------------------------------------------- encryption (CLI compatible)

const te = new TextEncoder();

async function deriveKey(password: string, kdfSalt: Uint8Array, m: number, t: number, p: number) {
  return argon2idAsync(te.encode(password), kdfSalt, { m, t, p, dkLen: 32, version: 0x13 });
}

/** Encrypts the salt in place, bound to the record's commitment (AAD), exactly like `qward --encrypt`. */
export async function encryptRecord(r: RecordFile, password: string): Promise<RecordFile> {
  if (!password) throw new Error("Password must not be empty.");
  if (!r.secret_salt) throw new Error("Record is already encrypted.");
  const kdfSalt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(24));
  const key = await deriveKey(password, kdfSalt, KDF.m, KDF.t, KDF.p);
  const ct = xchacha20poly1305(key, nonce, te.encode(r.commitment)).encrypt(hexToBytes(r.secret_salt));
  const out: RecordFile = { ...r, encrypted_salt: {
    kdf: "argon2id",
    m_cost_kib: KDF.m,
    t_cost: KDF.t,
    p_cost: KDF.p,
    kdf_salt: bytesToHex(kdfSalt),
    cipher: "xchacha20poly1305",
    nonce: bytesToHex(nonce),
    ciphertext: bytesToHex(ct),
  } };
  delete out.secret_salt;
  return out;
}

/** Returns the plain salt of a record, decrypting it if needed. Verifies it against the commitment. */
export async function recordSalt(r: RecordFile, password?: string): Promise<Hex> {
  let salt: Hex;
  if (r.secret_salt) {
    salt = r.secret_salt;
  } else {
    const e = r.encrypted_salt;
    if (!e) throw new Error("Record has no salt.");
    if (e.kdf !== "argon2id" || e.cipher !== "xchacha20poly1305") throw new Error("Unsupported encryption scheme.");
    if (e.m_cost_kib > KDF_MAX.m || e.t_cost > KDF_MAX.t || e.p_cost > KDF_MAX.p)
      throw new Error("Record asks for Argon2 parameters above the allowed maximum.");
    if (!password) throw new Error("This record is encrypted: enter its password.");
    const kdfSalt = hexToBytes(e.kdf_salt);
    const nonce = hexToBytes(e.nonce);
    if (kdfSalt.length < 8 || kdfSalt.length > 64 || nonce.length !== 24) throw new Error("Record encryption data is invalid.");
    const key = await deriveKey(password, kdfSalt, e.m_cost_kib, e.t_cost, e.p_cost);
    let pt: Uint8Array;
    try {
      pt = xchacha20poly1305(key, nonce, te.encode(r.commitment)).decrypt(hexToBytes(e.ciphertext));
    } catch {
      throw new Error("Wrong password or corrupted record.");
    }
    if (pt.length !== 32) throw new Error("Decrypted salt has the wrong length.");
    salt = bytesToHex(pt);
  }
  if (commitment(recordParams(r), salt) !== r.commitment) throw new Error("Record salt does not match its commitment.");
  return salt;
}

// ---------------------------------------------------------------------------- formatting

export const short = (h: string, a = 6, b = 4) => (h.length > a + b + 2 ? `${h.slice(0, a)}…${h.slice(-b)}` : h);

/** Parses a decimal ETH amount ("0.25") into wei without floating point. */
export function parseEth(input: string): bigint {
  const s = input.trim();
  if (!/^\d+(\.\d{1,18})?$/.test(s)) throw new Error("Enter an amount like 0.05 (up to 18 decimals).");
  const [i, f = ""] = s.split(".");
  return BigInt(i) * 10n ** 18n + BigInt((f + "0".repeat(18)).slice(0, 18));
}

export function formatEth(wei: bigint, maxDecimals = 6): string {
  const neg = wei < 0n;
  const v = neg ? -wei : wei;
  const i = v / 10n ** 18n;
  let f = (v % 10n ** 18n).toString().padStart(18, "0").slice(0, maxDecimals).replace(/0+$/, "");
  if (i === 0n && !f && v !== 0n) return `${neg ? "-" : ""}<0.${"0".repeat(maxDecimals - 1)}1`;
  return `${neg ? "-" : ""}${i}${f ? "." + f : ""}`;
}

export const ZERO_ADDRESS = zeroAddress;
