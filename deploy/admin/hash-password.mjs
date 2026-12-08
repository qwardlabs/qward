// Writes the admin secret file (scrypt hash only) from a password read from a file.
// usage: node hash-password.mjs <password-file> <out secret.json>
import { randomBytes, scryptSync } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
const [pwFile, out] = process.argv.slice(2);
const pw = readFileSync(pwFile, "utf8").trim();
if (pw.length < 16) throw new Error("password too short");
const o = { N: 32768, r: 8, p: 1 };
const salt = randomBytes(16);
const hash = scryptSync(pw, salt, 32, { ...o, maxmem: 256 * 1024 * 1024 });
writeFileSync(out, JSON.stringify({ scrypt: { ...o, salt: salt.toString("hex"), hash: hash.toString("hex") } }) + "\n", { mode: 0o600 });
console.log("wrote", out);
