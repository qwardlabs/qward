// node --test deploy/admin/server.test.mjs  (reads Robinhood Chain mainnet; nothing is written on chain)
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, scryptSync } from "node:crypto";

const dir = mkdtempSync(join(tmpdir(), "tfa-"));
const PW = randomBytes(18).toString("base64url");
const salt = randomBytes(16);
writeFileSync(join(dir, "secret.json"), JSON.stringify({ scrypt: { N: 1024, r: 8, p: 1, salt: salt.toString("hex"), hash: scryptSync(PW, salt, 32, { N: 1024, r: 8, p: 1 }).toString("hex") } }));
Object.assign(process.env, { QWARD_ADMIN_SECRET: join(dir, "secret.json"), QWARD_ADMIN_DATA: dir, QWARD_ORIGIN: "http://local.test", QWARD_INSECURE_COOKIE: "1" });
const { server } = await import("./server.mjs");
let base;
before(() => new Promise((r) => server.listen(0, "127.0.0.1", () => { base = `http://127.0.0.1:${server.address().port}/api/admin`; r(); })));
after(() => server.close());

const post = (p, body, h = {}) => fetch(base + p, { method: "POST", headers: { origin: "http://local.test", "content-type": "application/json", ...h }, body: JSON.stringify(body) });
const LAUNCHPAD_TOKEN = "0x5ba1e3ef451311b6053b20301c401371cd212cc0"; // a real launchpad token
const VAULT = "0xC7FcF9965eed6E36b9E3E70C33C976e381d41B37"; // a contract, not a launchpad token

test("rejects a wrong origin", async () => {
  assert.equal((await post("/login", { password: PW }, { origin: "https://evil.test" })).status, 403);
});

test("token endpoints need a session", async () => {
  assert.equal((await post("/token", { ca: LAUNCHPAD_TOKEN, buy_url: "" })).status, 401);
  assert.equal((await fetch(base + "/session")).status, 401);
});

let cookie;
test("logs in with the right password only", async () => {
  assert.equal((await post("/login", { password: "nope" + PW })).status, 401);
  const r = await post("/login", { password: PW });
  assert.equal(r.status, 204);
  cookie = r.headers.get("set-cookie").split(";")[0];
  assert.match(r.headers.get("set-cookie"), /HttpOnly; SameSite=Strict/);
  assert.equal((await fetch(base + "/session", { headers: { cookie } })).status, 200);
});

test("checks a real launchpad token and refuses other contracts", async () => {
  const ok = await (await post("/token/check", { ca: LAUNCHPAD_TOKEN }, { cookie })).json();
  assert.equal(ok.ca, LAUNCHPAD_TOKEN);
  assert.match(ok.curve, /^0x[0-9a-f]{40}$/);
  assert.ok(ok.symbol.length > 0);
  const bad = await post("/token/check", { ca: VAULT }, { cookie });
  assert.equal(bad.status, 422);
  assert.equal((await post("/token/check", { ca: "0x1234" }, { cookie })).status, 422);
  assert.ok(!existsSync(join(dir, "token.json")), "check must not write");
});

test("saves token.json and refuses a non-https buy link", async () => {
  assert.equal((await post("/token", { ca: LAUNCHPAD_TOKEN, buy_url: "http://x.test" }, { cookie })).status, 422);
  const r = await post("/token", { ca: LAUNCHPAD_TOKEN, buy_url: "https://buy.example/t/1" }, { cookie });
  assert.equal(r.status, 200);
  const saved = JSON.parse(readFileSync(join(dir, "token.json"), "utf8"));
  assert.equal(saved.ca, LAUNCHPAD_TOKEN);
  assert.equal(saved.buy_url, "https://buy.example/t/1");
  assert.equal(readFileSync(join(dir, "history.jsonl"), "utf8").trim().split("\n").length, 1);
});

test("logout ends the session", async () => {
  assert.equal((await post("/logout", {}, { cookie })).status, 204);
  assert.equal((await fetch(base + "/session", { headers: { cookie } })).status, 401);
});

test("locks an IP after five wrong passwords", async () => {
  const h = { "x-real-ip": "203.0.113.9" };
  for (let i = 0; i < 5; i++) assert.equal((await post("/login", { password: "x" + i }, h)).status, 401);
  assert.equal((await post("/login", { password: PW }, h)).status, 429);
});
