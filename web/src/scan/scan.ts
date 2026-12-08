import "../mono.css";
import { setupThemeToggle } from "../theme";
import { mountBlobText } from "../blobtext";
import { mountFooterPixels } from "../footerpixels";
import "./scan.css";
import { detect, scan, type ChainReport, type ScanResult } from "../../../engine/src/index.ts";

const form = document.querySelector<HTMLFormElement>("[data-scan-form]")!;
const input = document.querySelector<HTMLInputElement>("[data-scan-input]")!;
const go = document.querySelector<HTMLButtonElement>("[data-scan-go]")!;
const out = document.querySelector<HTMLElement>("[data-scan-out]")!;
const outRow = document.querySelector<HTMLElement>("[data-scan-row]")!;
const show = () => (outRow.hidden = false);

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

const fmt = (n: number) => (n >= 1000 ? n.toLocaleString("en-US", { maximumFractionDigits: 2 }) : String(+n.toPrecision(6)));

const LEVEL: Record<ChainReport["level"], string> = { protect: "Protect", mitigate: "Mitigate", monitor: "Monitor" };

function chainCard(r: ChainReport): string {
  if (r.error)
    return `<article class="ch err"><header><b>${esc(r.chainName)}</b><span class="pill">unavailable</span></header><p class="muted">${esc(r.error)}</p></article>`;
  const assets = r.assets
    .map((a) => `${fmt(a.amount)} ${esc(a.symbol)}${a.usd ? ` <i>≈ $${fmt(Math.round(a.usd))}</i>` : ""}`)
    .join(" · ");
  const key =
    r.keyExposed === true ? `<span class="pill bad">key public</span>` : r.keyExposed === false ? `<span class="pill ok">key hidden</span>` : "";
  return `<article class="ch">
    <header>
      <b>${esc(r.chainName)}</b>
      <span class="pill">${esc(r.kind)}</span>${key}
      <span class="pill">${LEVEL[r.level]}</span>
      <em class="sc">${r.score}</em>
    </header>
    ${assets ? `<p class="assets">${assets}</p>` : ""}
    <ul class="finds">${r.findings
      .map((f) => `<li class="${f.severity}"><b>${esc(f.title)}</b><span>${esc(f.detail)}</span></li>`)
      .join("")}</ul>
    ${
      r.plan.length
        ? `<details class="plan"><summary>What to do</summary><ol>${r.plan
            .map((s) => `<li><b>${esc(s.title)}</b><span>${esc(s.detail)}</span></li>`)
            .join("")}</ol></details>`
        : ""
    }
    ${r.explorer ? `<a class="exp" href="${esc(r.explorer)}" target="_blank" rel="noopener">Explorer ↗</a>` : ""}
  </article>`;
}

function render(res: ScanResult) {
  if (res.reports.every((r) => r.error)) {
    out.innerHTML = `<p class="warn">Could not reach ${res.reports.map((r) => esc(r.chainName)).join(", ")}: ${esc(res.reports[0].error ?? "")}. Try again in a minute.</p>`;
    return;
  }
  const active = res.reports.filter((r) => r.active || r.error);
  const idle = res.reports.filter((r) => !r.active && !r.error);
  // A chain counts when the address's own key is public, or a key that controls it (admin, owner, signer) is.
  const exposedChains = res.reports.filter(
    (r) => r.active && (r.keyExposed || r.findings.some((f) => f.severity === "critical" || f.severity === "high"))
  ).length;
  out.innerHTML = `
    <div class="summary g${res.grade}">
      <div class="grade">${res.grade}</div>
      <div>
        <b>Exposure score ${res.score}/100</b>
        <p>${esc(res.input)}</p>
        <p class="muted">${active.length} active chain${active.length === 1 ? "" : "s"} · exposed keys on ${exposedChains} chain${exposedChains === 1 ? "" : "s"}</p>
      </div>
      <button type="button" class="btn sm" data-share>Share on X</button>
    </div>
    <div class="chains-grid">${active.map(chainCard).join("") || `<p class="muted">No activity found.</p>`}</div>
    ${idle.length ? `<p class="muted idle">No activity on ${idle.map((r) => esc(r.chainName)).join(", ")}.</p>` : ""}`;
  show();
  out.querySelector("[data-share]")?.addEventListener("click", () => {
    const text = `My wallet scored ${res.score}/100 (grade ${res.grade}) on the Qward quantum exposure scanner. Exposed keys on ${exposedChains} chain(s).\n\nCheck yours:`;
    const url = `${location.origin}/scan/`;
    window.open(`https://x.com/intent/post?text=${encodeURIComponent(text)}&url=${encodeURIComponent(url)}`, "_blank", "noopener");
  });
}

async function run(addr: string) {
  const fam = detect(addr);
  if (!fam) {
    show();
    out.innerHTML = `<p class="warn">That is not an EVM (0x…), Bitcoin or Solana address.</p>`;
    return;
  }
  go.disabled = true;
  go.textContent = "Scanning…";
  show();
  out.innerHTML = `<p class="muted">Querying ${fam === "evm" ? "7 EVM chains" : fam === "btc" ? "Bitcoin" : "Solana"}…</p>`;
  history.replaceState(null, "", `?a=${encodeURIComponent(addr)}`);
  try {
    render(await scan(addr));
  } catch (e) {
    out.innerHTML = `<p class="warn">${esc((e as Error).message)}</p>`;
  } finally {
    go.disabled = false;
    go.textContent = "Scan";
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  void run(input.value.trim());
});

const pre = new URLSearchParams(location.search).get("a");
if (pre) {
  input.value = pre;
  void run(pre);
}

setupThemeToggle();
void mountBlobText();

const foot = document.querySelector<HTMLElement>(".mfoot");
if (foot) mountFooterPixels(foot);
