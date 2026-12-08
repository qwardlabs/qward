import type { ChainReport, Finding, ScanResult, Severity } from "./types.ts";

const WEIGHT: Record<Severity, number> = {
  critical: 45,
  high: 28,
  medium: 14,
  low: 5,
  info: 0,
  good: -20,
};

/** 0..100, higher = more exposed. */
export function scoreFindings(findings: Finding[]): number {
  const raw = findings.reduce((s, f) => s + WEIGHT[f.severity], 0);
  return Math.max(0, Math.min(100, raw));
}

export function grade(score: number): ScanResult["grade"] {
  if (score < 20) return "A";
  if (score < 40) return "B";
  if (score < 60) return "C";
  if (score < 80) return "D";
  return "F";
}

/** Overall score: the worst active chain (an attacker picks the weakest one). */
export function overall(reports: ChainReport[]): number {
  const active = reports.filter((r) => r.active && !r.error);
  return active.length ? Math.max(...active.map((r) => r.score)) : 0;
}
