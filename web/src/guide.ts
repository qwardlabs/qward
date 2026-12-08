// "How to use it": two short walkthroughs (browser app and offline CLI) with a static preview per step.
// Labels match web/app/index.html and the CLI so the preview looks like what the user will see.

type Step = { title: string; text: string; where: string; screen: string; note?: string };

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const field = (label: string, value: string) =>
  `<div class="gx-field"><span>${label}</span><b>${value}</b></div>`;
const btn = (label: string, kind = "") => `<span class="gx-btn ${kind}">${label}</span>`;
const radio = (label: string, on: boolean) => `<div class="gx-radio${on ? " on" : ""}"><i></i>${label}</div>`;
const term = (lines: string[]) =>
  `<pre class="gx-term">${lines
    .map((l) => (l.startsWith("$ ") ? `<span class="p">$</span> ${esc(l.slice(2))}` : l.startsWith("#") ? `<span class="c">${esc(l)}</span>` : esc(l)))
    .join("\n")}</pre>`;

const APP = "qwardlabs.com/app";
const VAULT = "0x692a9e52c14Eab358a51712CCb8188e132bba3E7";

const WEB: Step[] = [
  {
    title: "Connect",
    text: "Open the app and connect your wallet. Check that it is on Robinhood Chain.",
    where: APP,
    screen: `<div class="gx-card"><h4>Your Qward</h4><p class="gx-muted">Connect a wallet or look up an address.</p>${btn("Connect wallet", "pri")}<div class="gx-chip">Robinhood Chain · 4663</div></div>`,
  },
  {
    title: "Deposit",
    text: "Enter an amount and a record password. Keep your own address as the withdrawal recipient.",
    where: `${APP} · Deposit`,
    screen: `<div class="gx-card"><h4>Deposit</h4>${field("Deposit, ETH", "0.001")}${field("Withdrawal recipient", "0xYOU…")}${field("Record password", "••••••••••")}${field("Repeat password", "••••••••••")}${btn("Create and download record", "pri")}</div>`,
    note: "The record file plus its password is the second factor. Keep a copy somewhere safe (a password manager or an offline drive). Without it, the deposit cannot be withdrawn.",
  },
  {
    title: "Check",
    text: "The account appears under Accounts with its balance and nonce 0.",
    where: `${APP} · Overview`,
    screen: `<div class="gx-card"><h4>Accounts</h4><div class="gx-row"><span>0xYOU…</span><span class="gx-ok">Active</span><b>0.001 ETH</b></div>${field("Nonce", "0")}${field("ETH in the vault", "0.001")}</div>`,
  },
  {
    title: "Withdraw · step 1",
    text: "Load the record, enter its password, choose to keep or close the account, then Prepare and Announce.",
    where: `${APP} · Withdraw`,
    screen: `<div class="gx-card"><h4>Withdraw</h4>${field("Record file", "qward-record-…json")}${field("Record password", "••••••••••")}${radio("Keep the account: create the next record", true)}${radio("Close the account (empties the balance)", false)}<div class="gx-pair">${btn("Prepare")}${btn("Announce", "pri")}</div></div>`,
    note: "Keeping the account downloads a next record. That new file replaces the old one for the next withdrawal.",
  },
  {
    title: "Withdraw · step 2",
    text: "Wait one block, then Reveal and withdraw. The ETH goes to the recipient in the record.",
    where: `${APP} · Withdraw`,
    screen: `<div class="gx-card"><h4>Withdraw</h4><p class="gx-log">Announced in block 132110539. Step 2 unlocks in the next block.</p>${btn("Reveal and withdraw", "pri")}</div>`,
    note: "Send step 2 within about 22 hours of step 1. The app refuses a reveal in the last 2 hours of the 24-hour window.",
  },
];

const CLI: Step[] = [
  {
    title: "Download",
    text: "The desktop app has the same screens as the browser app and signs through your phone wallet (WalletConnect). The command-line tool is below it. Check a file before running it.",
    where: "terminal",
    screen: term([
      "# the file is intact",
      "$ sha256sum -c SHA256SUMS --ignore-missing",
      "qward-linux-x86_64: OK",
      "# it was built by the repository's CI",
      "$ gh attestation verify qward-linux-x86_64 --repo qwardlabs/qward",
    ]),
    note: "Or build it yourself from the source: cargo build --release in cli/.",
  },
  {
    title: "First run",
    text: "Allow the file to run once, then create the local state folder.",
    where: "terminal",
    screen: term([
      "# Windows (PowerShell)",
      "$ Unblock-File .\\qward-windows-x86_64.exe",
      "# macOS",
      "$ chmod +x qward-macos-arm64",
      "$ xattr -d com.apple.quarantine qward-macos-arm64",
      "# Linux",
      "$ chmod +x qward-linux-x86_64",
      "$ qward init",
    ]),
    note: "The binaries are not code-signed, so Windows and macOS ask once. The checks in step 1 are what prove the file is genuine.",
  },
  {
    title: "Commit",
    text: "Create a record for your first withdrawal. Nothing is sent; the salt stays in .qward/.",
    where: "terminal",
    screen: term([
      "$ qward --encrypt commit --depositor 0xYOU --recipient 0xYOU \\",
      "    --amount 1000000000000000 --nonce 0 --chain-id 4663 \\",
      `    --vault ${VAULT}`,
      "commitment : 0x6f7e…a80f",
      "record     : .qward/records/….json",
    ]),
  },
  {
    title: "Deposit",
    text: "Send depositAndCommit with the commitment from your own wallet or with cast.",
    where: "terminal",
    screen: term([
      "# dry run first (read-only)",
      "$ qward simulate --from 0xYOU --to 0x692a…a3E7 --data <calldata> --value 1000000000000000",
      `$ cast send ${VAULT.slice(0, 10)}… "depositAndCommit(bytes32)" 0x6f7e…a80f \\`,
      "    --value 0.001ether --rpc-url https://rpc.mainnet.chain.robinhood.com",
    ]),
  },
  {
    title: "Withdraw",
    text: "Encode both steps, send the announcement, then the reveal in a later block.",
    where: "terminal",
    screen: term([
      "$ qward encode-withdraw --record .qward/records/….json --close",
      "announce_calldata : 0xf6e4a721…",
      "calldata          : 0x961af102…",
      "$ qward status --record .qward/records/….json",
      "reveal window   : send the reveal before unix …",
    ]),
    note: "Records made in the browser work here too: qward status --record <file> reads them.",
  },
];

export function setupGuide(): void {
  const root = document.querySelector<HTMLElement>("#guide");
  if (!root) return;
  const list = root.querySelector<HTMLOListElement>("[data-guide-steps]")!;
  const screen = root.querySelector<HTMLElement>("[data-guide-screen]")!;
  const where = root.querySelector<HTMLElement>("[data-guide-where]")!;
  const note = root.querySelector<HTMLElement>("[data-guide-note]")!;
  const dl = root.querySelector<HTMLElement>("[data-guide-dl]")!;
  const panel = root.querySelector<HTMLElement>("#g-panel")!;
  const tabs = [...root.querySelectorAll<HTMLButtonElement>("[data-guide-tab]")];
  let steps = WEB;

  const show = (i: number) => {
    const s = steps[i];
    screen.innerHTML = s.screen;
    screen.classList.toggle("is-term", steps === CLI);
    where.textContent = s.where;
    note.textContent = s.note ?? "";
    note.hidden = !s.note;
    list.querySelectorAll("button").forEach((b, j) => b.setAttribute("aria-current", j === i ? "step" : "false"));
  };

  const load = (which: "web" | "cli") => {
    steps = which === "web" ? WEB : CLI;
    tabs.forEach((t) => t.setAttribute("aria-selected", String(t.dataset.guideTab === which)));
    panel.setAttribute("aria-labelledby", `g-tab-${which}`);
    dl.hidden = which !== "cli";
    list.innerHTML = steps
      .map(
        (s, i) =>
          `<li><button type="button"><span class="n">${String(i + 1).padStart(2, "0")}</span><b>${s.title}</b><span>${s.text}</span></button></li>`,
      )
      .join("");
    list.querySelectorAll("button").forEach((b, i) => b.addEventListener("click", () => show(i)));
    show(0);
  };

  tabs.forEach((t) => t.addEventListener("click", () => load(t.dataset.guideTab as "web" | "cli")));
  load("web");
}
