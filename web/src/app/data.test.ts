import { describe, expect, it } from "vitest";
import { type Address, type Hex, zeroAddress } from "viem";
import type { ActivityItem } from "./chain";
import { buildModel, monthGrid } from "./data";
import { ZERO32 } from "./core";

const A = "0x00000000000000000000000000000000000000a1" as Address;
const B = "0x00000000000000000000000000000000000000b2" as Address;
const tx = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as Hex;
const E = 10n ** 18n;

// newest first, like readActivity()
const items: ActivityItem[] = [
  { kind: "commitment", depositor: A, next: ZERO32, nonce: 2n, block: 50n, tx: tx(9), logIndex: 0 },
  { kind: "withdraw", depositor: A, recipient: B, amount: 2n * E, asset: zeroAddress, nonce: 1n, block: 50n, tx: tx(9), logIndex: 1 },
  { kind: "announce", depositor: A, intent: tx(7), nonce: 1n, block: 40n, tx: tx(8), logIndex: 0 },
  { kind: "announce", depositor: B, intent: tx(6), nonce: 0n, block: 35n, tx: tx(7), logIndex: 0 },
  { kind: "withdraw", depositor: A, recipient: B, amount: 1n * E, asset: zeroAddress, nonce: 0n, block: 30n, tx: tx(6), logIndex: 1 },
  { kind: "announce", depositor: A, intent: tx(5), nonce: 0n, block: 20n, tx: tx(5), logIndex: 0 },
  { kind: "deposit", depositor: B, amount: E / 2n, asset: zeroAddress, block: 15n, tx: tx(4), logIndex: 0 },
  { kind: "deposit", depositor: A, amount: 3n * E, asset: zeroAddress, block: 10n, tx: tx(3), logIndex: 0 },
];

describe("buildModel", () => {
  const m = buildModel(items);

  it("summarises accounts from events", () => {
    expect(m.accounts.map((a) => a.depositor)).toEqual([A, B]); // most recent activity first
    const a = m.accounts[0];
    expect(a.netEth).toBe(0n);
    expect([a.deposits, a.withdrawals, a.announcements]).toEqual([1, 2, 2]);
    expect(a.closed).toBe(true);
    expect(a.pending).toBe(false);
    const b = m.accounts[1];
    expect(b.netEth).toBe(E / 2n);
    expect(b.pending).toBe(true);
    expect(b.closed).toBe(false);
  });

  it("tracks vault ETH over time and announcement outcomes", () => {
    expect(m.series.map((p) => p.value)).toEqual([3n * E, 3n * E + E / 2n, 2n * E + E / 2n, E / 2n]);
    expect([m.deposits, m.withdrawals, m.announcements]).toEqual([2, 2, 3]);
    // newest first: A's second (revealed), B's (pending), A's first (revealed)
    expect(m.recentAnnouncements).toEqual([true, false, true]);
  });

  it("is empty for no events", () => {
    const e = buildModel([]);
    expect(e.accounts).toEqual([]);
    expect(e.recentAnnouncements).toEqual([]);
  });
});

describe("monthGrid", () => {
  it("keeps the strongest event per month", () => {
    const t = (iso: string) => Date.parse(iso) / 1000;
    const times = new Map<bigint, number>([
      [10n, t("2026-03-02T00:00:00Z")],
      [20n, t("2026-03-20T00:00:00Z")],
      [30n, t("2026-04-01T12:00:00Z")],
      [50n, t("2027-01-05T12:00:00Z")],
    ]);
    const g = monthGrid(items.filter((i) => i.depositor === A), (b) => times.get(b));
    expect([...g.keys()]).toEqual([2027, 2026]);
    expect(g.get(2026)![2]).toBe("announce"); // deposit + announce in March
    expect(g.get(2026)![3]).toBe("withdraw");
    expect(g.get(2027)![0]).toBe("withdraw");
    expect(g.get(2026)![0]).toBeNull();
  });
});
