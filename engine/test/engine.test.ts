// Offline unit tests: node --test test/
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { test } from "node:test";
import { analyzeBytecode, base58Decode, btcType, detect, isOnCurve, isSolanaAddress } from "../src/index.ts";
import { scoreFindings, grade } from "../src/score.ts";

test("detect families", () => {
  assert.equal(detect("0x" + "ab".repeat(20)), "evm");
  assert.equal(detect("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), "btc");
  assert.equal(detect("bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"), "btc");
  assert.equal(detect("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), "btc");
  assert.equal(detect("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), "btc");
  assert.equal(detect("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), "sol");
  assert.equal(detect("hello"), null);
  assert.equal(detect("0x1234"), null);
});

test("btc address types", () => {
  assert.equal(btcType("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")?.type, "P2WPKH");
  assert.equal(btcType("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3")?.type, "P2WSH");
  assert.equal(btcType("bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297")?.type, "P2TR");
  assert.equal(btcType("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")?.type, "P2PKH");
  assert.equal(btcType("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")?.type, "P2SH");
  assert.equal(btcType("Bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), null, "mixed case is invalid bech32");
});

test("base58 decodes 32-byte Solana keys", () => {
  assert.equal(base58Decode("11111111111111111111111111111111")?.length, 32);
  assert.ok(isSolanaAddress("So11111111111111111111111111111111111111112"));
  assert.ok(!isSolanaAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
});

test("ed25519 public keys are on the curve, about half of random bytes are not", () => {
  for (let i = 0; i < 40; i++) {
    const { publicKey } = generateKeyPairSync("ed25519");
    const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
    assert.ok(isOnCurve(new Uint8Array(raw)), "generated key must be on curve");
  }
  let off = 0;
  for (let i = 0; i < 400; i++) if (!isOnCurve(new Uint8Array(randomBytes(32)))) off++;
  assert.ok(off > 120 && off < 280, `off-curve ratio looks wrong: ${off}/400`);
});

test("bytecode: selectors, PUSH data skipped, ecrecover heuristic, minimal proxy", () => {
  // PUSH4 0xd505accf, PUSH1 0x01, GAS, STATICCALL
  const info = analyzeBytecode("0x63d505accf60015afa");
  assert.ok(info.selectors.has("d505accf"));
  assert.ok(info.ecrecover);
  // 0xfa inside PUSH2 data is not an opcode
  assert.ok(!analyzeBytecode("0x600161fafa00").ecrecover);
  const proxy = analyzeBytecode(
    "0x363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3"
  );
  assert.equal(proxy.minimalProxyTarget, "0xbebebebebebebebebebebebebebebebebebebebe");
});

test("bytecode: QwardAccount exposes pkHash() and SEED()", (t) => {
  const p = new URL("../../contracts/out/QwardAccount.sol/QwardAccount.json", import.meta.url);
  if (!existsSync(p)) return t.skip("run forge build first");
  const art = JSON.parse(readFileSync(p, "utf8"));
  const info = analyzeBytecode(art.deployedBytecode.object);
  assert.ok(info.selectors.has("3dea5476") && info.selectors.has("0edc4737"));
});

test("scoring and grades", () => {
  assert.equal(scoreFindings([]), 0);
  assert.equal(scoreFindings([{ id: "x", severity: "critical", title: "", detail: "" }]), 45);
  assert.equal(scoreFindings([{ id: "x", severity: "good", title: "", detail: "" }]), 0);
  assert.equal(grade(0), "A");
  assert.equal(grade(85), "F");
});
