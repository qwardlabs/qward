// Cross-checks the web implementation against values produced independently by the Rust CLI,
// the Solidity tests and `cast`. Run: npm test
import { describe, expect, it } from "vitest";
import { encodeFunctionData, toFunctionSelector, type Address, type Hex } from "viem";
import {
  VAULT_ABI,
  commitment,
  encryptRecord,
  formatEth,
  intentHash,
  newRecord,
  parseEth,
  parseRecord,
  preimage,
  recordFileName,
  recordSalt,
  serializeRecord,
} from "./core";
import cliEncrypted from "./fixtures/cli-encrypted-record.json";

const a = (b: string) => `0x${"0".repeat(38)}${b}` as Address;
const SALT = `0x${"11".repeat(32)}` as Hex;
const P = { depositor: a("a1"), recipient: a("b2"), amount: 10n ** 18n, nonce: 7n, vault: a("c3"), chainId: 46630n };

describe("hashing matches the CLI and the contract", () => {
  it("native commitment (cli solidity_vector_native)", () => {
    expect((preimage(P, SALT).length - 2) / 2).toBe(188);
    expect(commitment(P, SALT)).toBe("0x6441d08c9090ede54f679c4c992757104af0310fd89de742e28ce6acf52aeead");
  });

  it("intent (cli intent_vector, ERC-20 token 0x..d4)", () => {
    expect(intentHash(SALT, P.recipient, P.amount, a("d4"), `0x${"22".repeat(32)}`, 7n)).toBe(
      "0xa8417bb7aa23bc466a754aea261a21a21ad352ac433e4025789ad2e39c762149",
    );
  });

  it("withdraw calldata (cli calldata_matches_cast_calldata)", () => {
    const cd = encodeFunctionData({
      abi: VAULT_ABI,
      functionName: "withdrawWithSecret",
      args: [SALT, P.recipient, P.amount, `0x${"22".repeat(32)}`],
    });
    expect(cd).toBe(
      "0x961af102" +
        "11".repeat(32) +
        "00".repeat(31) + "b2" +
        "0000000000000000000000000000000000000000000000000de0b6b3a7640000" +
        "22".repeat(32),
    );
  });

  it("selectors (cast sig)", () => {
    expect(toFunctionSelector("announceWithdrawal(bytes32)")).toBe("0xf6e4a721");
    expect(toFunctionSelector("withdrawWithSecret(bytes32,address,uint256,bytes32)")).toBe("0x961af102");
  });
});

describe("records are interchangeable with the CLI", () => {
  it("decrypts a record encrypted by `qward --encrypt`", async () => {
    const r = parseRecord(JSON.stringify(cliEncrypted));
    const salt = await recordSalt(r, "fixture-password");
    expect(commitment({ ...P, nonce: 3n }, salt)).toBe(r.commitment);
    await expect(recordSalt(r, "wrong")).rejects.toThrow(/Wrong password/);
    await expect(recordSalt(r)).rejects.toThrow(/encrypted/);
  }, 60_000);

  it("round-trips its own encrypted records and never writes the plain salt", async () => {
    const plain = newRecord(P, SALT, 1);
    const enc = await encryptRecord(plain, "pw");
    const text = serializeRecord(enc);
    expect(text).not.toContain("11111111");
    expect(text).not.toContain("secret_salt");
    expect(await recordSalt(parseRecord(text), "pw")).toBe(SALT);
    // The ciphertext is bound to the commitment, like the CLI.
    const moved = { ...parseRecord(text), commitment: `0x${"ab".repeat(32)}` as Hex };
    await expect(recordSalt(moved, "pw")).rejects.toThrow();
  }, 60_000);

  it("serialises like the CLI (field order, lower-case hex, file name)", () => {
    const r = newRecord(P, SALT, 5);
    expect(Object.keys(JSON.parse(serializeRecord(r)))).toEqual([
      "version", "chain_id", "vault", "depositor", "recipient", "token", "amount", "nonce", "secret_salt", "commitment", "created_at",
    ]);
    expect(recordFileName(r)).toBe("00000000-n7-6441d08c9090.json");
  });

  it("rejects tampered and unsupported records", () => {
    const r = newRecord(P, SALT, 5);
    expect(() => parseRecord(serializeRecord({ ...r, amount: "2" }))).toThrow(/inconsistent/);
    expect(() => parseRecord(serializeRecord({ ...r, token: a("d4") }))).toThrow(/ERC-20/);
    expect(() => parseRecord("{")).toThrow(/JSON/);
    const big = JSON.parse(JSON.stringify(cliEncrypted));
    big.encrypted_salt.m_cost_kib = 4 * 1024 * 1024;
    return expect(recordSalt(parseRecord(JSON.stringify(big)), "x")).rejects.toThrow(/maximum/);
  });
});

describe("amounts", () => {
  it("parses and formats ETH exactly", () => {
    expect(parseEth("1")).toBe(10n ** 18n);
    expect(parseEth("0.000000000000000001")).toBe(1n);
    expect(parseEth("12.5")).toBe(125n * 10n ** 17n);
    expect(() => parseEth("1e18")).toThrow();
    expect(() => parseEth("-1")).toThrow();
    expect(() => parseEth("0.0000000000000000001")).toThrow();
    expect(formatEth(1234567890000000000n)).toBe("1.234567");
    expect(formatEth(0n)).toBe("0");
    expect(formatEth(1n)).toBe("<0.000001");
  });
});
