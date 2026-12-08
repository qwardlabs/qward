// Adapter between raw vault events (chain.ts) and the dashboard. Pure functions over ActivityItem[],
// so the view never computes chain facts itself and this layer can be swapped for an indexer later.

import { type Address, zeroAddress } from "viem";
import type { ActivityItem } from "./chain";
import { ZERO32 } from "./core";

export interface AccountSummary {
  depositor: Address;
  /** Native ETH in minus out, from events. The drawer reads the exact balance from the contract. */
  netEth: bigint;
  deposits: number;
  withdrawals: number;
  announcements: number;
  lastBlock: bigint;
  /** Last commitment change set it to zero. */
  closed: boolean;
  /** An announcement newer than the last withdrawal. */
  pending: boolean;
  events: ActivityItem[]; // newest first
}

export interface VaultModel {
  accounts: AccountSummary[]; // most recent activity first
  series: { block: bigint; value: bigint }[]; // native ETH held by the vault after each flow event, oldest first
  deposits: number;
  withdrawals: number;
  announcements: number;
  /** Status of the latest announcements, newest first: true = revealed (withdrawn), false = still pending. */
  recentAnnouncements: boolean[];
}

export function buildModel(items: ActivityItem[]): VaultModel {
  const oldestFirst = [...items].reverse();
  const by = new Map<Address, AccountSummary>();
  const series: VaultModel["series"] = [];
  let tvl = 0n;
  const announceDone: { depositor: Address; block: bigint; done: boolean }[] = [];

  for (const ev of oldestFirst) {
    let a = by.get(ev.depositor);
    if (!a) {
      a = { depositor: ev.depositor, netEth: 0n, deposits: 0, withdrawals: 0, announcements: 0, lastBlock: 0n, closed: false, pending: false, events: [] };
      by.set(ev.depositor, a);
    }
    a.events.unshift(ev);
    a.lastBlock = ev.block;
    if (ev.kind === "deposit") {
      a.deposits++;
      if (ev.asset === zeroAddress) {
        a.netEth += ev.amount;
        tvl += ev.amount;
        series.push({ block: ev.block, value: tvl });
      }
    } else if (ev.kind === "withdraw") {
      a.withdrawals++;
      a.pending = false;
      const open = [...announceDone].reverse().find((x) => x.depositor === ev.depositor && !x.done);
      if (open) open.done = true;
      if (ev.asset === zeroAddress) {
        a.netEth -= ev.amount;
        tvl -= ev.amount;
        series.push({ block: ev.block, value: tvl });
      }
    } else if (ev.kind === "announce") {
      a.announcements++;
      a.pending = true;
      announceDone.push({ depositor: ev.depositor, block: ev.block, done: false });
    } else if (ev.kind === "commitment") {
      a.closed = ev.next === ZERO32;
    }
  }

  const accounts = [...by.values()].sort((x, y) => (y.lastBlock > x.lastBlock ? 1 : y.lastBlock < x.lastBlock ? -1 : 0));
  return {
    accounts,
    series,
    deposits: accounts.reduce((n, a) => n + a.deposits, 0),
    withdrawals: accounts.reduce((n, a) => n + a.withdrawals, 0),
    announcements: accounts.reduce((n, a) => n + a.announcements, 0),
    recentAnnouncements: announceDone.reverse().slice(0, 5).map((x) => x.done),
  };
}

export type MonthMark = "withdraw" | "announce" | "deposit" | null;

/** Strongest event per calendar month (withdraw > announce > deposit), keyed by year. */
export function monthGrid(events: ActivityItem[], timeOf: (block: bigint) => number | undefined): Map<number, MonthMark[]> {
  const rank = { withdraw: 3, announce: 2, deposit: 1 } as const;
  const years = new Map<number, MonthMark[]>();
  for (const ev of events) {
    if (ev.kind === "commitment") continue;
    const t = timeOf(ev.block);
    if (t === undefined) continue;
    const d = new Date(t * 1000);
    const row = years.get(d.getFullYear()) ?? Array<MonthMark>(12).fill(null);
    const cur = row[d.getMonth()];
    if (!cur || rank[ev.kind] > rank[cur]) row[d.getMonth()] = ev.kind;
    years.set(d.getFullYear(), row);
  }
  return new Map([...years.entries()].sort((a, b) => b[0] - a[0]));
}
