// End-to-end test of the web app's chain logic against a local anvil node and the real contract.
// Uses the same functions as the UI (chain.ts / core.ts); only the wallet is a local test key.
// Run: bash scripts/web-e2e-anvil.sh   (skipped unless QWARD_E2E_RPC and QWARD_E2E_VAULT are set)
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type Address, type Hex, createPublicClient, createWalletClient, defineChain, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { ZERO32, encryptRecord, newRecord, parseEth, parseRecord, recordSalt, serializeRecord } from "./core";
import {
  announce,
  checkRecord,
  depositAndCommit,
  explain,
  readActivity,
  readStatus,
  reveal,
  topUp,
  waitTx,
  withdrawalIntent,
} from "./chain";

const RPC = process.env.QWARD_E2E_RPC;
const RPC_URL = RPC ?? "http://127.0.0.1:1"; // placeholder so the skipped suite can still be collected
const VAULT = process.env.QWARD_E2E_VAULT as Address | undefined;
const CLI = process.env.QWARD_E2E_CLI;
// anvil's first two well-known development keys (public test keys, never funded on a real chain)
const PK1 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const PK2 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f377b8d665b8d2";

describe.skipIf(!RPC || !VAULT)("web app flow on anvil", () => {
  const chain = defineChain({ id: 31337, name: "anvil", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [RPC_URL] } } });
  const client = createPublicClient({ chain, transport: http(RPC_URL), cacheTime: 0 });
  const me = privateKeyToAccount(PK1);
  const wallet = createWalletClient({ chain, transport: http(RPC_URL), account: me });
  const w = { wallet, account: me.address, client, vault: VAULT! };
  const bob = "0x000000000000000000000000000000000000B0b0" as Address;
  const mine = () => client.request({ method: "evm_mine" as never, params: [] as never });
  const params = (nonce: bigint, amount: bigint) => ({ depositor: me.address, recipient: bob, amount, nonce, vault: VAULT!, chainId: 31337n });

  it("deposit, status, two-step withdrawal, close, activity", async () => {
    // 1. Encrypted record made in the browser code; the Rust CLI must accept it.
    const salt0 = (await import("./core")).randomSalt();
    const r0 = await encryptRecord(newRecord(params(0n, parseEth("1")), salt0), "web-pass");
    const text0 = serializeRecord(r0);
    if (CLI) {
      const dir = mkdtempSync(join(tmpdir(), "qward-"));
      const f = join(dir, "r0.json");
      writeFileSync(f, text0);
      const out = execFileSync(CLI, ["--json", "verify", "--record", f], { env: { ...process.env, QWARD_PASSWORD: "web-pass" } }).toString();
      expect(JSON.parse(out).matches_record).toBe(true);
    }

    // 2. First deposit sets the commitment.
    await waitTx(await depositAndCommit(w, r0.commitment, parseEth("3")), client);
    let s = await readStatus(me.address, client, VAULT);
    expect(s.balance).toBe(parseEth("3"));
    expect(checkRecord(parseRecord(text0), s, 31337, VAULT).ready).toBe(true);

    // Top-up against the active commitment works; against a wrong one it is refused with a readable reason.
    await waitTx(await topUp(w, r0.commitment, parseEth("0.5")), client);
    await expect(topUp(w, `0x${"ab".repeat(32)}` as Hex, 1n).catch((e) => Promise.reject(new Error(explain(e))))).rejects.toThrow(
      /active commitment changed/,
    );

    // 3. Withdraw 1 ETH and rotate to a next record.
    const salt = await recordSalt(parseRecord(text0), "web-pass");
    const r1 = newRecord(params(1n, parseEth("2.5")), (await import("./core")).randomSalt());
    const x = { salt, record: r0, next: r1.commitment };
    // Reveal before announce is explained, not sent.
    await expect(reveal(w, x).catch((e) => Promise.reject(new Error(explain(e))))).rejects.toThrow(/No announcement/);
    const aHash = await announce(w, x);
    const aRcpt = await waitTx(aHash, client);
    s = await readStatus(me.address, client, VAULT);
    expect(s.intent?.hash).toBe(withdrawalIntent(x));
    await mine(); // anvil only mines on transactions; a real chain moves on its own
    expect((await client.getBlockNumber()) > aRcpt.blockNumber).toBe(true);
    await waitTx(await reveal(w, x), client);
    expect(await client.getBalance({ address: bob })).toBe(parseEth("1"));

    s = await readStatus(me.address, client, VAULT);
    expect(s.nonce).toBe(1n);
    expect(s.commitment).toBe(r1.commitment);
    expect(checkRecord(r1, s, 31337, VAULT).ready).toBe(true);
    expect(checkRecord(parseRecord(text0), s, 31337, VAULT).ready).toBe(false);

    // 4. Close: withdraw the rest, next = 0.
    const x2 = { salt: await recordSalt(r1), record: r1, next: ZERO32 };
    await waitTx(await announce(w, x2), client);
    await mine();
    await waitTx(await reveal(w, x2), client);
    expect(await client.getBalance({ address: bob })).toBe(parseEth("3.5"));
    s = await readStatus(me.address, client, VAULT);
    expect(s.balance).toBe(0n);
    expect(s.commitment).toBe(ZERO32);

    // 5. Activity: newest first, only this vault's events, filter by depositor works.
    const all = await readActivity({ fromBlock: 0n }, client, VAULT);
    expect(all.map((e) => e.kind).slice(0, 3)).toEqual(["withdraw", "commitment", "announce"]); // reveal emits CommitmentUpdated, then Withdrawn
    expect(all.filter((e) => e.kind === "withdraw")).toHaveLength(2);
    expect(all.filter((e) => e.kind === "deposit")).toHaveLength(2);
    const other = privateKeyToAccount(PK2).address;
    expect(await readActivity({ fromBlock: 0n, depositor: other }, client, VAULT)).toHaveLength(0);
  }, 180_000);
});
