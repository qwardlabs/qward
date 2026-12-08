#!/usr/bin/env node
// Usage: node engine/src/cli.ts <address> [--json]
// Works with Node 22.6+ (type stripping). Read-only: public RPCs/APIs only.

import { scan } from "./index.ts";

const args = process.argv.slice(2);
const json = args.includes("--json");
const address = args.find((a) => !a.startsWith("--"));
if (!address) {
  console.error("usage: node engine/src/cli.ts <0x… | bc1… | solana address> [--json]");
  process.exit(2);
}

const r = await scan(address);
if (json) {
  console.log(JSON.stringify(r, null, 2));
} else {
  console.log(`\n${r.input}  (${r.family})  score ${r.score}/100  grade ${r.grade}\n`);
  for (const c of r.reports) {
    if (c.error) {
      console.log(`  ${c.chainName.padEnd(18)} error: ${c.error}`);
      continue;
    }
    if (!c.active) {
      console.log(`  ${c.chainName.padEnd(18)} no activity`);
      continue;
    }
    const assets = c.assets.map((a) => `${a.amount} ${a.symbol}${a.usd ? ` ($${a.usd.toFixed(0)})` : ""}`).join(", ");
    console.log(`  ${c.chainName.padEnd(18)} ${c.kind} · ${c.level} · score ${c.score}${assets ? ` · ${assets}` : ""}`);
    for (const f of c.findings) console.log(`      [${f.severity}] ${f.title}`);
  }
  console.log("");
}
