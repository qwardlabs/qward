// Qward admin API: sets the token CA and buy link shown on qwardlabs.com.
// No dependencies (Node 22). Listens on 127.0.0.1 only; nginx proxies /api/admin/ to it.
//
//   POST /api/admin/login        {password}            -> 204 + session cookie
//   POST /api/admin/logout                             -> 204
//   GET  /api/admin/session                            -> {ok, expires}
//   POST /api/admin/token/check  {ca}                  -> on-chain check, nothing written
//   POST /api/admin/token        {ca, buy_url}        -> checks, then writes token.json
//
// Files: QWARD_ADMIN_SECRET (JSON {scrypt: {salt, hash, N, r, p}}), QWARD_ADMIN_DATA/token.json + history.jsonl.
import { createServer } from "node:http";
import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { appendFileSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PORT = Number(process.env.PORT || 8797);
const ORIGIN = process.env.QWARD_ORIGIN || "https://qwardlabs.com";
const RPC = process.env.QWARD_RPC || "https://rpc.mainnet.chain.robinhood.com";
const DATA = process.env.QWARD_ADMIN_DATA || "/var/lib/qward-admin";
const SECRET_FILE = process.env.QWARD_ADMIN_SECRET || "/etc/qward-admin/secret.json";
const INSECURE_COOKIE = process.env.QWARD_INSECURE_COOKIE === "1"; // tests on http://127.0.0.1 only
export const LAUNCHPAD_FACTORY = "0x7ed598bcef8bd9edd8c97a195c6d13f40801ec7e"; // launchpad V2 factory
const SEL_GET_LAUNCHED = "0x3cf28b5a"; // getLaunchedToken(address)

const SESSION_MS = 2 * 60 * 60 * 1000;
const IP_FAILS = 5, IP_WINDOW_MS = 15 * 60 * 1000;
const GLOBAL_FAILS = 30, GLOBAL_WINDOW_MS = 60 * 60 * 1000;

const secret = JSON.parse(readFileSync(SECRET_FILE, "utf8")).scrypt;
const sessions = new Map(); // token -> expiry ms
const fails = new Map(); // ip -> [timestamps]
let globalFails = [];

const scryptAsync = (pw, salt, o) =>
  new Promise((res, rej) => scrypt(pw, salt, 32, { N: o.N, r: o.r, p: o.p, maxmem: 256 * 1024 * 1024 }, (e, k) => (e ? rej(e) : res(k))));

async function passwordOk(pw) {
  if (typeof pw !== "string" || pw.length === 0 || pw.length > 256) return false;
  const key = await scryptAsync(pw, Buffer.from(secret.salt, "hex"), secret);
  return timingSafeEqual(key, Buffer.from(secret.hash, "hex"));
}

function locked(ip, now) {
  globalFails = globalFails.filter((t) => now - t < GLOBAL_WINDOW_MS);
  const mine = (fails.get(ip) || []).filter((t) => now - t < IP_WINDOW_MS);
  fails.set(ip, mine);
  return mine.length >= IP_FAILS || globalFails.length >= GLOBAL_FAILS;
}

function session(req) {
  const m = /(?:^|;\s*)tfa=([0-9a-f]{64})/.exec(req.headers.cookie || "");
  if (!m) return null;
  const exp = sessions.get(m[1]);
  if (!exp || exp < Date.now()) {
    sessions.delete(m[1]);
    return null;
  }
  return { token: m[1], expires: exp };
}

// ---------------------------------------------------------------- chain reads
async function call(to, data) {
  const r = await fetch(RPC, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }),
    signal: AbortSignal.timeout(10_000),
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error.message || "eth_call failed");
  return j.result;
}
const addr = (hex) => (hex && hex.length >= 66 ? "0x" + hex.slice(-40).toLowerCase() : null);
function str(hex) {
  const b = Buffer.from(hex.slice(2), "hex");
  if (b.length < 64) return "";
  const len = Number(b.readBigUInt64BE(56));
  return b.subarray(64, 64 + Math.min(len, 64)).toString("utf8").replace(/[^\x20-\x7e]/g, "");
}

// getLaunchedToken(address) on the launchpad factory (V2): token, curve, deployer, creatorFeeRecipient, pairToken,
// graduationThreshold, poolFee, tickSpacing, creatorTaxBps, buybackEnabled, phase, sweptQuote, sweptTokens, sweptAt, exists
const word = (hex, i) => "0x" + hex.slice(2 + i * 64, 2 + (i + 1) * 64);
export const PHASES = ["bonding curve", "swept", "graduated (Uniswap v4)", "rescued"];

/** Accepts only a token the launchpad factory itself launched, and reads its launch record. */
export async function checkToken(ca) {
  const t = ca.toLowerCase();
  const rec = await call(LAUNCHPAD_FACTORY, SEL_GET_LAUNCHED + t.slice(2).padStart(64, "0")).catch(() => null);
  if (!rec || rec.length < 2 + 15 * 64 || BigInt(word(rec, 14)) === 0n) throw new Error("This address is not a token launched by the launchpad.");
  if (addr(word(rec, 0)) !== t) throw new Error("The launchpad record does not match this token.");
  const curve = addr(word(rec, 1));
  const back = addr(await call(curve, "0xfc0c546a")); // curve.token()
  if (back !== t) throw new Error("The token's curve does not point back at it.");
  const [name, symbol] = await Promise.all([call(t, "0x06fdde03"), call(t, "0x95d89b41")]);
  const phase = Number(BigInt(word(rec, 10)));
  return {
    ca: t,
    curve,
    name: str(name),
    symbol: str(symbol),
    graduated: phase >= 2,
    phase: PHASES[phase] ?? String(phase),
    pair: addr(word(rec, 4)),
    creator: addr(word(rec, 3)),
    buyback: BigInt(word(rec, 9)) !== 0n,
  };
}

function validBuyUrl(u) {
  if (u === "") return true;
  try {
    const x = new URL(u);
    return x.protocol === "https:" && u.length <= 300 && !/\s/.test(u);
  } catch {
    return false;
  }
}

function writeToken(obj) {
  const f = join(DATA, "token.json");
  writeFileSync(f + ".tmp", JSON.stringify(obj, null, 2) + "\n", { mode: 0o644 });
  renameSync(f + ".tmp", f);
  appendFileSync(join(DATA, "history.jsonl"), JSON.stringify(obj) + "\n", { mode: 0o600 });
}

// ---------------------------------------------------------------- http
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function send(res, code, body, headers = {}) {
  res.writeHead(code, { "cache-control": "no-store", "content-type": "application/json", ...headers });
  res.end(body === undefined ? "" : JSON.stringify(body));
}
async function readJson(req) {
  let size = 0;
  const parts = [];
  for await (const c of req) {
    size += c.length;
    if (size > 4096) throw Object.assign(new Error("Body too large."), { code: 413 });
    parts.push(c);
  }
  try {
    return JSON.parse(Buffer.concat(parts).toString("utf8") || "{}");
  } catch {
    throw Object.assign(new Error("Invalid JSON."), { code: 400 });
  }
}
const cookie = (v, maxAge) => `tfa=${v}; Path=/api/admin; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${INSECURE_COOKIE ? "" : "; Secure"}`;

export const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const path = url.pathname.replace(/^\/api\/admin/, "");
  const ip = req.headers["x-real-ip"] || req.socket.remoteAddress || "?";
  try {
    if (req.method === "POST") {
      if (req.headers.origin !== ORIGIN) return send(res, 403, { error: "Wrong origin." });
      if (!String(req.headers["content-type"] || "").startsWith("application/json")) return send(res, 415, { error: "JSON only." });
    }
    if (req.method === "POST" && path === "/login") {
      const now = Date.now();
      if (locked(ip, now)) return send(res, 429, { error: "Too many attempts. Try again later." });
      const { password } = await readJson(req);
      const ok = await passwordOk(password);
      if (!ok) {
        fails.get(ip).push(now);
        globalFails.push(now);
        await sleep(400);
        return send(res, 401, { error: "Wrong password." });
      }
      fails.delete(ip);
      const token = randomBytes(32).toString("hex");
      sessions.set(token, now + SESSION_MS);
      return send(res, 204, undefined, { "set-cookie": cookie(token, SESSION_MS / 1000) });
    }
    if (req.method === "GET" && path === "/session") {
      const s = session(req);
      return s ? send(res, 200, { ok: true, expires: s.expires }) : send(res, 401, { ok: false });
    }
    const s = session(req);
    if (req.method === "POST" && path === "/logout") {
      if (s) sessions.delete(s.token);
      return send(res, 204, undefined, { "set-cookie": cookie("", 0) });
    }
    if (!s) return send(res, 401, { error: "Log in first." });

    if (req.method === "POST" && (path === "/token/check" || path === "/token")) {
      const body = await readJson(req);
      const ca = String(body.ca ?? "").trim();
      const buy = String(body.buy_url ?? "").trim();
      if (path === "/token" && ca === "" && buy === "") {
        writeToken({ ca: "", buy_url: "", updated_at: new Date().toISOString() });
        return send(res, 200, { ok: true, cleared: true });
      }
      if (!/^0x[0-9a-fA-F]{40}$/.test(ca)) return send(res, 422, { error: "The CA must be a 0x address with 40 hex characters." });
      if (path === "/token" && !validBuyUrl(buy)) return send(res, 422, { error: "The buy link must start with https://" });
      let info;
      try {
        info = await checkToken(ca);
      } catch (e) {
        return send(res, 422, { error: e.message });
      }
      if (path === "/token/check") return send(res, 200, info);
      const saved = { ...info, ca, buy_url: buy, updated_at: new Date().toISOString() };
      writeToken(saved);
      return send(res, 200, saved);
    }
    return send(res, 404, { error: "Not found." });
  } catch (e) {
    return send(res, e.code >= 400 && e.code < 500 ? e.code : 500, { error: e.code ? e.message : "Server error." });
  }
});

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  server.listen(PORT, "127.0.0.1", () => console.log(`qward-admin on 127.0.0.1:${PORT}`));
}
