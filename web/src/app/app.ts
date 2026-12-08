import "./app.css";
import { setupThemeToggle } from "../theme";
setupThemeToggle();
import { type Address, type EIP1193Provider, type Hex, type WalletClient, createWalletClient, custom, getAddress, isAddress, zeroAddress } from "viem";
import { WC_PROJECT_ID, connectWalletConnect, disconnectWalletConnect, qrDataUrl, resumeWalletConnect } from "./walletconnect";
import { isDesktop, saveFileDesktop, setupDesktopLinks } from "./desktop";
import {
  ZERO32,
  encryptRecord,
  formatEth,
  intentHash,
  isEncrypted,
  newRecord,
  parseEth,
  parseRecord,
  randomSalt,
  recordFileName,
  recordParams,
  recordSalt,
  serializeRecord,
  short,
  type RecordFile,
} from "./core";
import {
  VAULT,
  type ActivityItem,
  type VaultStatus,
  addrUrl,
  announce,
  checkRecord,
  depositAndCommit,
  describeCall,
  withdrawalIntent,
  explain,
  publicClient,
  readActivity,
  readStatus,
  reveal,
  robinhood,
  topUp,
  txUrl,
  waitPastBlock,
  waitTx,
} from "./chain";
import { type AccountSummary, type VaultModel, buildModel, monthGrid } from "./data";

// ============================================================================ tiny DOM helpers (no innerHTML with data)

const $ = <T extends HTMLElement = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector<T>(sel)!;
const $$ = <T extends HTMLElement = HTMLElement>(sel: string) => [...document.querySelectorAll<T>(sel)];

type Child = Node | string | null | undefined | false;
function h(tag: string, attrs: Record<string, string> = {}, ...children: Child[]): HTMLElement {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const c of children) if (c !== null && c !== undefined && c !== false) el.append(c);
  return el;
}
const link = (href: string, text: string) => h("a", { href, target: "_blank", rel: "noopener" }, text);
const mono = (text: string, title?: string) => h("span", { class: "mono", ...(title ? { title } : {}) }, text);
const show = (el: HTMLElement, on: boolean) => (el.hidden = !on);

function kv(rows: [string, Child][]): HTMLElement {
  return h("dl", { class: "kv" }, ...rows.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}
function checks(items: [string, boolean][]): HTMLElement {
  return h("ul", { class: "checks" }, ...items.map(([t, ok]) => h("li", { class: ok ? "ok" : "bad" }, `${ok ? "✓" : "✕"} ${t}`)));
}
function logLine(box: HTMLElement, text: string, kind: "info" | "ok" | "err" = "info", href?: string) {
  const line = h("p", { class: `l-${kind}` }, text, href ? " " : null, href ? link(href, "view transaction") : null);
  box.append(line);
  line.scrollIntoView({ block: "nearest" });
}
function download(name: string, text: string) {
  if (isDesktop()) return void saveFileDesktop(name, text).catch((e) => window.alert(`Could not save the record: ${explain(e)}. Use "Download again".`));
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
const readFile = (input: HTMLInputElement) => {
  const f = input.files?.[0];
  if (!f) throw new Error("Choose a record file first.");
  if (f.size > 64 * 1024) throw new Error("This file is too large to be a record.");
  return f.text();
};
async function busy<T>(btn: HTMLButtonElement, label: string, fn: () => Promise<T>): Promise<T | undefined> {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
}
const when = (ts: bigint) => new Date(Number(ts) * 1000).toLocaleString();

// ============================================================================ safety checks (audit F1, V-2)

/** A record only works for the wallet, chain and vault it was made for; sending it from anything else locks funds. */
function assertRecordFor(r: RecordFile) {
  if (!W.account || getAddress(r.depositor) !== W.account)
    throw new Error(`This record belongs to ${r.depositor}, but the connected wallet is ${W.account ?? "none"}. Switch back to that wallet.`);
  if (r.chain_id !== robinhood.id || getAddress(r.vault) !== VAULT) throw new Error("This record is for another chain or vault.");
}

/** Refuse a reveal close to the end of the announcement window: if it lands late or fails, the salt is public
 *  and a holder of the wallet key could announce their own withdrawal once the window ends. */
const REVEAL_MARGIN = 2n * 3600n;
async function assertRevealWindow() {
  const s = await readStatus(W.account!);
  if (!s.intent) throw new Error("No pending announcement for this wallet. Send step 1 first.");
  const now = (await publicClient.getBlock()).timestamp; // chain time, what the contract compares against
  if (now + REVEAL_MARGIN >= s.intent.timestamp + s.ttl)
    throw new Error(
      `The announcement is too close to its 24-hour limit (ends ${when(s.intent.timestamp + s.ttl)}). Do not reveal now: wait until it ends, then announce again.`,
    );
}

// ============================================================================ wallet

interface Wallet6963 {
  info: { uuid: string; name: string; icon: string; rdns: string };
  provider: EIP1193Provider;
}
const discovered = new Map<string, Wallet6963>();
window.addEventListener("eip6963:announceProvider", (e) => {
  const d = (e as CustomEvent<Wallet6963>).detail;
  if (d?.info?.uuid && d.provider) discovered.set(d.info.uuid, d);
});
window.dispatchEvent(new Event("eip6963:requestProvider"));

const W: { provider?: EIP1193Provider; account?: Address; client?: WalletClient } = {};
const CHAIN_HEX = `0x${robinhood.id.toString(16)}`;

async function ensureChain() {
  const p = W.provider!;
  const current = (await p.request({ method: "eth_chainId" })) as string;
  if (parseInt(current, 16) === robinhood.id) return;
  try {
    await p.request({ method: "wallet_switchEthereumChain", params: [{ chainId: CHAIN_HEX }] });
  } catch (e) {
    if ((e as { code?: number }).code !== 4902) throw e;
    await p.request({
      method: "wallet_addEthereumChain",
      params: [{
        chainId: CHAIN_HEX,
        chainName: robinhood.name,
        nativeCurrency: robinhood.nativeCurrency,
        rpcUrls: [...robinhood.rpcUrls.default.http],
        blockExplorerUrls: [robinhood.blockExplorers!.default.url],
      }],
    });
  }
}

function writer() {
  if (!W.client || !W.account) throw new Error("Connect a wallet first.");
  return { wallet: W.client, account: W.account };
}

const listening = new WeakSet<object>();

async function connectWith(provider: EIP1193Provider) {
  const accounts = (await provider.request({ method: "eth_requestAccounts" })) as string[];
  if (!accounts?.length) throw new Error("The wallet returned no account.");
  W.provider = provider;
  await ensureChain();
  setAccount(getAddress(accounts[0]));
  if (!listening.has(provider)) {
    listening.add(provider);
    provider.on?.("accountsChanged", (a: string[]) => (W.provider === provider ? (a.length ? setAccount(getAddress(a[0])) : disconnect()) : undefined));
    provider.on?.("chainChanged", () => (W.provider === provider ? void renderNet() : undefined));
  }
}

function setAccount(a: Address) {
  if (W.account && W.account !== a) pendingNew = null; // a record is bound to the wallet that made it (audit F1)
  W.account = a;
  W.client = createWalletClient({ chain: robinhood, transport: custom(W.provider!), account: a });
  $("[data-connect]").textContent = short(a);
  $$("[data-needs-wallet]").forEach((el) => show(el, false));
  show($("[data-deposit]"), true);
  show($("[data-withdraw]"), true);
  const addr = $<HTMLInputElement>("[data-status-form] input");
  if (!addr.value) addr.value = a;
  renderNet();
  resetWithdraw();
  void loadDeposit();
  void selectAccount(a);
  renderRecent();
  renderAccounts();
  void renderHero();
}

function disconnect() {
  W.account = undefined;
  W.client = undefined;
  $("[data-connect]").textContent = "Connect wallet";
  $$("[data-needs-wallet]").forEach((el) => show(el, true));
  show($("[data-deposit]"), false);
  show($("[data-withdraw]"), false);
  show($("[data-net]"), false);
}

async function renderNet() {
  const el = $("[data-net]");
  if (!W.provider) return show(el, false);
  const id = parseInt((await W.provider.request({ method: "eth_chainId" })) as string, 16);
  el.textContent = id === robinhood.id ? robinhood.name : "Wrong network";
  el.className = `net ${id === robinhood.id ? "ok" : "bad"}`;
  show(el, true);
}

async function pairPhone(box: HTMLElement) {
  const img = h("img", { class: "wc-qr", alt: "WalletConnect QR code" }) as HTMLImageElement;
  const copy = h("button", { type: "button", class: "pill" }, "Copy link");
  const cancel = h("button", { type: "button", class: "pill" }, "Cancel");
  const note = h("p", { class: "wc-note" }, "Preparing a pairing code…");
  box.replaceChildren(h("div", { class: "wc" }, img, note, h("div", { class: "wc-act" }, copy, cancel)));
  show(box, true);
  let link = "";
  copy.addEventListener("click", () => link && void navigator.clipboard.writeText(link).catch(() => undefined));
  cancel.addEventListener("click", () => {
    show(box, false);
    void disconnectWalletConnect();
  });
  try {
    const p = await connectWalletConnect(async (uri) => {
      link = uri;
      img.src = await qrDataUrl(uri);
      note.textContent = "Scan with your phone wallet (it needs Robinhood Chain added). Approve the connection there.";
    });
    show(box, false);
    await connectWith(p);
  } catch (e) {
    if (!box.hidden) box.replaceChildren(h("p", { class: "l-err" }, explain(e)));
  }
}

$("[data-connect]").addEventListener("click", async () => {
  const box = $("[data-wallets]");
  const list = [...discovered.values()];
  const injected = (window as unknown as { ethereum?: EIP1193Provider }).ethereum;
  const phone = Boolean(WC_PROJECT_ID);
  if (list.length === 0 && !injected) {
    if (phone) return pairPhone(box);
    box.replaceChildren(
      h("p", {}, isDesktop() ? "This build has no WalletConnect project id, so it cannot reach a wallet. Use a release build or the web app." : "No browser wallet found. Install one (for example MetaMask or Rabby) and reload this page."),
    );
    return show(box, true);
  }
  const choose = async (p: EIP1193Provider) => {
    show(box, false);
    try {
      await connectWith(p);
    } catch (e) {
      box.replaceChildren(h("p", { class: "l-err" }, explain(e)));
      show(box, true);
    }
  };
  if (list.length <= 1 && !phone) return choose(list[0]?.provider ?? injected!);
  const options = list.length ? list : [{ info: { uuid: "injected", name: "Browser wallet", icon: "", rdns: "" }, provider: injected! }];
  const wc = h("button", { type: "button", class: "wallet" }, h("span", { class: "wc-ic", "aria-hidden": "true" }, "▦"), "WalletConnect (phone)");
  wc.addEventListener("click", () => void pairPhone(box));
  box.replaceChildren(
    h("p", {}, "Choose a wallet:"),
    ...options.map((w) => {
      const b = h("button", { type: "button", class: "wallet" }, w.info.icon ? h("img", { src: w.info.icon, alt: "" }) : null, w.info.name);
      b.addEventListener("click", () => choose(w.provider));
      return b;
    }),
    ...(phone ? [wc] : []),
  );
  show(box, true);
});

setupDesktopLinks();

// Reconnect a WalletConnect session from a previous run (its keys live in this browser profile only).
void resumeWalletConnect()
  .then((p) => p && connectWith(p))
  .catch(() => undefined);

// ============================================================================ status

const vaultLink = $<HTMLAnchorElement>("[data-vault-link]");
vaultLink.href = addrUrl(VAULT);
vaultLink.textContent = short(VAULT, 8, 6);

function statusView(s: VaultStatus): HTMLElement {
  const pending: Child = s.intent
    ? h("span", {}, mono(short(s.intent.hash, 10, 8), s.intent.hash), ` · block ${s.intent.blockNumber} · replaceable after ${when(s.intent.timestamp + s.ttl)}`)
    : "none";
  return kv([
    ["Address", link(addrUrl(s.depositor), short(s.depositor, 8, 6))],
    ["Commitment", s.commitment === ZERO32 ? "none" : mono(short(s.commitment, 10, 8), s.commitment)],
    ["Nonce", String(s.nonce)],
    ["Balance", `${formatEth(s.balance)} ETH`],
    ["Assets with a balance", String(s.activeAssets)],
    ["Pending announcement", pending],
    ["Read at block", String(s.block)],
  ]);
}

async function loadStatus(addr: string) {
  const out = $("[data-status-out]");
  if (!isAddress(addr)) return out.replaceChildren(h("p", { class: "l-err" }, "Enter a valid 0x address."));
  out.replaceChildren(h("p", { class: "muted" }, "Reading…"));
  try {
    out.replaceChildren(statusView(await readStatus(getAddress(addr))));
  } catch (e) {
    out.replaceChildren(h("p", { class: "l-err" }, explain(e)));
  }
}

$("[data-status-form]").addEventListener("submit", (e) => {
  e.preventDefault();
  void selectAccount($<HTMLInputElement>("[data-status-form] input").value.trim());
});

$<HTMLInputElement>("[data-status-record]").addEventListener("change", async (e) => {
  const out = $("[data-status-record-out]");
  try {
    const r = parseRecord(await readFile(e.target as HTMLInputElement));
    const s = await readStatus(getAddress(r.depositor));
    const c = checkRecord(r, s);
    out.replaceChildren(
      kv([
        ["Depositor", mono(short(r.depositor, 8, 6), r.depositor)],
        ["Recipient", mono(short(r.recipient, 8, 6), r.recipient)],
        ["Amount", `${formatEth(BigInt(r.amount))} ETH`],
        ["Nonce", String(r.nonce)],
        ["Encrypted", isEncrypted(r) ? "yes" : "no"],
      ]),
      checks([
        ["Robinhood Chain", c.chain],
        ["This vault", c.vault],
        ["Commitment is the active one", c.commitment],
        ["Nonce matches", c.nonce],
        ["Balance covers the amount", c.balance],
      ]),
      h("p", { class: c.ready ? "l-ok" : "l-err" }, c.ready ? "Ready to withdraw." : "Not usable for the next withdrawal."),
    );
  } catch (err) {
    out.replaceChildren(h("p", { class: "l-err" }, explain(err)));
  }
});

// ============================================================================ deposit

let pendingNew: { record: RecordFile; text: string; value: bigint } | null = null;
let depositStatus: VaultStatus | null = null;

async function loadDeposit() {
  if (!W.account) return;
  const state = $("[data-deposit-state]");
  state.replaceChildren(h("p", { class: "muted" }, "Reading your account…"));
  try {
    depositStatus = await readStatus(W.account);
  } catch (e) {
    return state.replaceChildren(h("p", { class: "l-err" }, explain(e)));
  }
  const s = depositStatus;
  const fresh = s.commitment === ZERO32;
  state.replaceChildren(
    fresh
      ? h("p", {}, "No active commitment for this wallet. Create a record and make the first deposit.")
      : h("p", {}, "Active commitment ", mono(short(s.commitment, 10, 8), s.commitment), ` · balance ${formatEth(s.balance)} ETH · nonce ${s.nonce}`),
  );
  show($("[data-new-form]"), fresh && !pendingNew);
  show($("[data-new-confirm]"), fresh && !!pendingNew);
  show($("[data-topup-form]"), !fresh);
  const rec = $<HTMLInputElement>("[data-new-form] [name=recipient]");
  if (!rec.value) rec.value = W.account;
}

$("[data-new-form]").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target as HTMLFormElement;
  const log = $("[data-deposit-log]");
  const get = (n: string) => (f.elements.namedItem(n) as HTMLInputElement).value.trim();
  try {
    if (!W.account || !depositStatus) throw new Error("Connect a wallet first.");
    const recipient = get("recipient");
    if (!isAddress(recipient) || getAddress(recipient) === zeroAddress) throw new Error("Enter a valid, non-zero recipient address.");
    const value = parseEth(get("deposit"));
    const amount = get("amount") ? parseEth(get("amount")) : value;
    if (value === 0n || amount === 0n) throw new Error("Amounts must be greater than zero.");
    if (amount > value) throw new Error("The withdrawal amount cannot be larger than the deposit.");
    const pw = (f.elements.namedItem("pw") as HTMLInputElement).value;
    if (pw !== (f.elements.namedItem("pw2") as HTMLInputElement).value) throw new Error("Passwords do not match.");
    const btn = f.querySelector<HTMLButtonElement>("button")!;
    await busy(btn, pw ? "Encrypting…" : "Creating…", async () => {
      let r = newRecord(
        { depositor: W.account!, recipient: getAddress(recipient), amount, nonce: depositStatus!.nonce, vault: VAULT, chainId: BigInt(robinhood.id) },
        randomSalt(),
      );
      if (pw) r = await encryptRecord(r, pw);
      const text = serializeRecord(r);
      pendingNew = { record: r, text, value };
      download(recordFileName(r), text);
    });
    const r = pendingNew!.record;
    $("[data-new-summary]").replaceChildren(
      kv([
        ["Record file", mono(recordFileName(r))],
        ["Commitment", mono(short(r.commitment, 10, 8), r.commitment)],
        ["Next withdrawal", `${formatEth(BigInt(r.amount))} ETH to ${short(r.recipient, 8, 6)}`],
        ["Deposit", `${formatEth(value)} ETH`],
        ["Encrypted", isEncrypted(r) ? "yes" : "no (anyone with the file can withdraw together with your wallet)"],
      ]),
    );
    $<HTMLInputElement>("[data-saved]").checked = false;
    $<HTMLButtonElement>("[data-deposit-send]").disabled = true;
    show($("[data-new-form]"), false);
    show($("[data-new-confirm]"), true);
  } catch (err) {
    logLine(log, explain(err), "err");
  }
});

$<HTMLInputElement>("[data-saved]").addEventListener("change", (e) => {
  $<HTMLButtonElement>("[data-deposit-send]").disabled = !(e.target as HTMLInputElement).checked;
});
$("[data-redownload]").addEventListener("click", () => pendingNew && download(recordFileName(pendingNew.record), pendingNew.text));
$("[data-new-cancel]").addEventListener("click", () => {
  pendingNew = null;
  void loadDeposit();
});

$<HTMLButtonElement>("[data-deposit-send]").addEventListener("click", async (e) => {
  const log = $("[data-deposit-log]");
  const p = pendingNew;
  if (!p) return;
  await busy(e.target as HTMLButtonElement, "Confirm in wallet…", async () => {
    try {
      await ensureChain();
      const s = await readStatus(W.account!);
      if (s.commitment !== ZERO32) throw new Error("This wallet already has an active commitment. Reload and use top-up instead.");
      if (BigInt(p.record.nonce) !== s.nonce) throw new Error("The account nonce changed. Start over to create a new record.");
      assertRecordFor(p.record);
      logLine(log, `About to: ${describeCall("depositAndCommit", [p.record.commitment], p.value)}`);
      const hash = await depositAndCommit(writer(), p.record.commitment, p.value);
      logLine(log, "Deposit sent, waiting for confirmation…", "info", txUrl(hash));
      await waitTx(hash);
      logLine(log, `Deposited ${formatEth(p.value)} ETH. Keep the record file: it is the second factor for your withdrawal.`, "ok", txUrl(hash));
      pendingNew = null;
      await loadDeposit();
      void loadStatus(W.account!);
      void loadActivity();
    } catch (err) {
      logLine(log, explain(err), "err");
    }
  });
});

$("[data-topup-form]").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target as HTMLFormElement;
  const log = $("[data-deposit-log]");
  await busy(f.querySelector("button")!, "Confirm in wallet…", async () => {
    try {
      const value = parseEth((f.elements.namedItem("amount") as HTMLInputElement).value);
      if (value === 0n) throw new Error("Amount must be greater than zero.");
      await ensureChain();
      const s = await readStatus(W.account!);
      if (s.commitment === ZERO32) throw new Error("No active commitment: create a record first.");
      logLine(log, `About to: ${describeCall("deposit", [s.commitment], value)}`);
      const hash = await topUp(writer(), s.commitment, value);
      logLine(log, "Top-up sent, waiting for confirmation…", "info", txUrl(hash));
      await waitTx(hash);
      logLine(log, `Added ${formatEth(value)} ETH under your current commitment.`, "ok", txUrl(hash));
      f.reset();
      await loadDeposit();
      void loadActivity();
    } catch (err) {
      logLine(log, explain(err), "err");
    }
  });
});

// ============================================================================ withdraw

interface Current {
  record: RecordFile;
  salt: Hex;
  password?: string;
  status: VaultStatus;
}
let cur: Current | null = null;
let plan: { next: Hex; nextRecord?: RecordFile; nextText?: string; announcedBlock?: bigint } | null = null;
let midWithdrawal = false;

window.addEventListener("beforeunload", (e) => {
  if (midWithdrawal) e.preventDefault();
});

function resetWithdraw() {
  cur = null;
  plan = null;
  midWithdrawal = false;
  $("[data-load-out]").replaceChildren();
  $("[data-withdraw-log]").replaceChildren();
  show($("[data-next]"), false);
  show($("[data-steps]"), false);
  show($("[data-resume]"), false);
}

$("[data-load-form]").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target as HTMLFormElement;
  const out = $("[data-load-out]");
  const log = $("[data-withdraw-log]");
  resetWithdraw();
  await busy(f.querySelector("button")!, "Checking…", async () => {
    try {
      if (!W.account) throw new Error("Connect a wallet first.");
      const r = parseRecord(await readFile(f.elements.namedItem("file") as HTMLInputElement));
      const pwRow = $("[data-pw-row]");
      const pw = (f.elements.namedItem("pw") as HTMLInputElement).value;
      if (isEncrypted(r) && !pw) {
        show(pwRow, true);
        throw new Error("This record is encrypted: enter its password and load again.");
      }
      if (getAddress(r.depositor) !== W.account)
        throw new Error(`This record belongs to ${r.depositor}. Connect that wallet to withdraw.`);
      const salt = await recordSalt(r, pw || undefined);
      const status = await readStatus(W.account);
      const c = checkRecord(r, status);
      out.replaceChildren(
        kv([
          ["Withdraw", `${formatEth(BigInt(r.amount))} ETH`],
          ["To", link(addrUrl(r.recipient), short(r.recipient, 8, 6))],
          ["Nonce", String(r.nonce)],
          ["Vault balance", `${formatEth(status.balance)} ETH`],
        ]),
        checks([
          ["Robinhood Chain and this vault", c.chain && c.vault],
          ["Commitment is the active one", c.commitment],
          ["Nonce matches", c.nonce],
          ["Balance covers the amount", c.balance],
        ]),
      );
      if (!c.ready) throw new Error("This record cannot be used for the next withdrawal (see the checks above).");
      cur = { record: r, salt, password: pw || undefined, status };
      setupNext();
    } catch (err) {
      logLine(log, explain(err), "err");
    }
  });
});

function setupNext() {
  if (!cur) return;
  const { record: r, status: s } = cur;
  const amount = BigInt(r.amount);
  const rest = s.balance - amount;
  const closable = rest === 0n && s.activeAssets <= 1n;

  // Something is already announced: either it is ours (resume) or it blocks us until it expires.
  if (s.intent) {
    const closeIntent = intentHash(cur.salt, getAddress(r.recipient), amount, null, ZERO32, BigInt(r.nonce));
    if (s.intent.hash === closeIntent) {
      plan = { next: ZERO32, announcedBlock: s.intent.blockNumber };
      return showSteps(true);
    }
    show($("[data-resume]"), true);
    logLine(
      $("[data-withdraw-log]"),
      `An announcement is already pending (block ${s.intent.blockNumber}). If you sent it from this page, load the next record you saved below. Otherwise it can be replaced after ${when(s.intent.timestamp + s.ttl)}.`,
      "info",
    );
    if (BigInt(Math.floor(Date.now() / 1000)) < s.intent.timestamp + s.ttl) return;
  }

  const form = $("[data-next]");
  $<HTMLInputElement>("[data-rotate] [name=recipient]", form).value = r.recipient;
  $<HTMLInputElement>("[data-rotate] [name=amount]", form).value = rest > 0n ? formatEth(rest, 18) : "";
  $("[data-next-pw-hint]").textContent = isEncrypted(r)
    ? "The next record is encrypted with the same password as this one."
    : "The next record is not encrypted, like this one. Use the CLI to encrypt it.";
  const closeRadio = $<HTMLInputElement>("[data-close-row] input");
  closeRadio.disabled = !closable;
  $("[data-close-row]").classList.toggle("disabled", !closable);
  $<HTMLInputElement>("[data-next] input[value=rotate]").checked = true;
  show($("[data-rotate]"), true);
  show(form, true);
}

$$<HTMLInputElement>("[data-next] input[name=next]").forEach((el) =>
  el.addEventListener("change", () => show($("[data-rotate]"), $<HTMLInputElement>("[data-next] input[value=rotate]").checked)),
);

$<HTMLButtonElement>("[data-next-make]").addEventListener("click", async (e) => {
  const log = $("[data-withdraw-log]");
  if (!cur) return;
  const c = cur;
  await busy(e.target as HTMLButtonElement, "Preparing…", async () => {
    try {
      if ($<HTMLInputElement>("[data-next] input[value=close]").checked) {
        plan = { next: ZERO32 };
      } else {
        const form = $("[data-rotate]");
        const recipient = $<HTMLInputElement>("[name=recipient]", form).value.trim();
        if (!isAddress(recipient) || getAddress(recipient) === zeroAddress) throw new Error("Enter a valid, non-zero next recipient.");
        const amount = parseEth($<HTMLInputElement>("[name=amount]", form).value);
        if (amount === 0n) throw new Error("The next amount must be greater than zero.");
        const p = recordParams(c.record);
        let nr = newRecord({ ...p, recipient: getAddress(recipient), amount, nonce: p.nonce + 1n }, randomSalt());
        if (c.password) nr = await encryptRecord(nr, c.password);
        const text = serializeRecord(nr);
        plan = { next: nr.commitment, nextRecord: nr, nextText: text };
        download(recordFileName(nr), text);
      }
      show($("[data-next]"), false);
      showSteps(false);
    } catch (err) {
      logLine(log, explain(err), "err");
    }
  });
});

function showSteps(announced: boolean) {
  if (!plan || !cur) return;
  const nr = plan.nextRecord;
  $("[data-next-summary]").replaceChildren(
    kv(
      nr
        ? [
            ["Next record file", mono(recordFileName(nr))],
            ["Next withdrawal", `${formatEth(BigInt(nr.amount))} ETH to ${short(nr.recipient, 8, 6)} (nonce ${nr.nonce})`],
            ["Next commitment", mono(short(nr.commitment, 10, 8), nr.commitment)],
          ]
        : [["After this withdrawal", plan.next === ZERO32 ? "Account closed (no next commitment)" : mono(short(plan.next, 10, 8), plan.next)]],
    ),
  );
  const needSave = !!plan.nextText && !announced;
  show($("[data-next-saved-row]"), needSave);
  $<HTMLInputElement>("[data-next-saved]").checked = false;
  $<HTMLButtonElement>("[data-announce]").disabled = needSave || announced;
  $("[data-step1]").classList.toggle("done", announced);
  $<HTMLButtonElement>("[data-reveal]").disabled = true;
  show($("[data-steps]"), true);
  if (announced) {
    midWithdrawal = true;
    void armReveal();
  }
}

$<HTMLInputElement>("[data-next-saved]").addEventListener("change", (e) => {
  $<HTMLButtonElement>("[data-announce]").disabled = !(e.target as HTMLInputElement).checked;
});

async function armReveal() {
  if (!plan?.announcedBlock) return;
  const btn = $<HTMLButtonElement>("[data-reveal]");
  btn.textContent = "Waiting for the next block…";
  await waitPastBlock(plan.announcedBlock);
  btn.textContent = "Send";
  btn.disabled = false;
}

$<HTMLButtonElement>("[data-announce]").addEventListener("click", async (e) => {
  const log = $("[data-withdraw-log]");
  if (!cur || !plan) return;
  const x = { salt: cur.salt, record: cur.record, next: plan.next };
  await busy(e.target as HTMLButtonElement, "Confirm in wallet…", async () => {
    try {
      await ensureChain();
      logLine(log, `About to: ${describeCall("announceWithdrawal", [withdrawalIntent(x)])}`);
      const hash = await announce(writer(), x);
      midWithdrawal = true;
      logLine(log, "Announcement sent, waiting for confirmation…", "info", txUrl(hash));
      const rc = await waitTx(hash);
      logLine(log, `Announced in block ${rc.blockNumber}. Step 2 unlocks in the next block.`, "ok", txUrl(hash));
      plan!.announcedBlock = rc.blockNumber;
      $("[data-step1]").classList.add("done");
      void armReveal();
    } catch (err) {
      logLine(log, explain(err), "err");
    }
  });
  if (plan.announcedBlock) $<HTMLButtonElement>("[data-announce]").disabled = true;
});

$<HTMLButtonElement>("[data-reveal]").addEventListener("click", async (e) => {
  const log = $("[data-withdraw-log]");
  if (!cur || !plan) return;
  const x = { salt: cur.salt, record: cur.record, next: plan.next };
  const done = await busy(e.target as HTMLButtonElement, "Confirm in wallet…", async () => {
    try {
      await ensureChain();
      assertRecordFor(x.record);
      await assertRevealWindow();
      const rp = recordParams(x.record);
      logLine(log, `About to: ${describeCall("withdrawWithSecret", [x.salt, rp.recipient, rp.amount, x.next])}`);
      const hash = await reveal(writer(), x);
      logLine(log, "Withdrawal sent, waiting for confirmation…", "info", txUrl(hash));
      await waitTx(hash);
      midWithdrawal = false;
      $("[data-step2]").classList.add("done");
      logLine(
        log,
        plan!.next === ZERO32
          ? `Withdrew ${formatEth(BigInt(cur!.record.amount))} ETH. The account is closed.`
          : `Withdrew ${formatEth(BigInt(cur!.record.amount))} ETH. Your next record (nonce ${cur!.record.nonce + 1}) is now the active one; the old record cannot be used again.`,
        "ok",
        txUrl(hash),
      );
      return true;
    } catch (err) {
      logLine(log, explain(err), "err");
      return false;
    }
  });
  if (done) {
    $<HTMLButtonElement>("[data-reveal]").disabled = true;
    void loadStatus(W.account!);
    void loadDeposit();
    void loadActivity();
  }
});

$<HTMLInputElement>("[data-resume-file]").addEventListener("change", async (e) => {
  const log = $("[data-withdraw-log]");
  try {
    if (!cur?.status.intent) throw new Error("Load the current record first.");
    const text = await readFile(e.target as HTMLInputElement);
    const nr = parseRecord(text);
    const r = cur.record;
    if (getAddress(nr.depositor) !== getAddress(r.depositor) || nr.nonce !== r.nonce + 1)
      throw new Error(`That is not the next record of this account (expected nonce ${r.nonce + 1}).`);
    const intent = intentHash(cur.salt, getAddress(r.recipient), BigInt(r.amount), null, nr.commitment, BigInt(r.nonce));
    if (intent !== cur.status.intent.hash) throw new Error("The pending announcement was not made with this next record.");
    plan = { next: nr.commitment, nextRecord: nr, nextText: text, announcedBlock: cur.status.intent.blockNumber };
    show($("[data-resume]"), false);
    show($("[data-next]"), false);
    showSteps(true);
    logLine(log, "Matched the pending announcement. Continue with step 2.", "ok");
  } catch (err) {
    logLine(log, explain(err), "err");
  }
});

// ============================================================================ activity

const LABEL: Record<ActivityItem["kind"], string> = {
  deposit: "Deposit",
  announce: "Announced",
  withdraw: "Withdrawal",
  commitment: "Commitment",
};

function activityRow(a: ActivityItem): HTMLElement {
  let detail: Child;
  if (a.kind === "deposit") detail = `${formatEth(a.amount)} ${a.asset === zeroAddress ? "ETH" : `token ${short(a.asset)}`}`;
  else if (a.kind === "withdraw") detail = h("span", {}, `${formatEth(a.amount)} ${a.asset === zeroAddress ? "ETH" : "token"} → `, link(addrUrl(a.recipient), short(a.recipient)));
  else if (a.kind === "announce") detail = h("span", {}, "intent ", mono(short(a.intent, 8, 6), a.intent));
  else detail = a.next === ZERO32 ? "closed" : h("span", {}, `nonce ${a.nonce} · `, mono(short(a.next, 8, 6), a.next));
  return h(
    "li",
    { class: `ev ev-${a.kind}` },
    h("span", { class: "ev-k" }, LABEL[a.kind]),
    h("span", { class: "ev-d" }, detail),
    h("span", { class: "ev-a" }, link(addrUrl(a.depositor), short(a.depositor))),
    h("span", { class: "ev-b" }, link(txUrl(a.tx), `#${a.block}`)),
  );
}

let activitySeq = 0;
let lastItems: ActivityItem[] = [];
let model: VaultModel = buildModel([]);
let tvl: bigint | null = null;
let head: bigint | null = null;
let filter: "all" | "deposit" | "announce" | "withdraw" = "all";
let aFilter: "all" | "active" | "closed" = "all";
let scope: "vault" | "mine" = "vault";
let selected: Address | null = null;
const blockTime = new Map<bigint, number>();

const pct = (part: bigint, whole: bigint) => (whole > 0n ? Number((part * 10000n) / whole) / 100 : 0);
const mineOnly = () => $<HTMLInputElement>("[data-activity-mine]").checked && !!W.account;
const isMine = (a: Address) => !!W.account && a.toLowerCase() === W.account.toLowerCase();

// ---------------------------------------------------------------- left: hero, recent, chart

async function renderHero() {
  const num = $("[data-hero-num]");
  const bar = $("[data-hero-bar]");
  const note = $("[data-hero-note]");
  $("[data-hero-when]").textContent = head ? `block ${head}` : "Reading…";
  if (scope === "vault") {
    num.textContent = tvl === null ? "–" : formatEth(tvl, 4);
    $("[data-hero-label]").textContent = "ETH locked in the vault";
    $("[data-hero-delta]").textContent = `${model.accounts.length} account${model.accounts.length === 1 ? "" : "s"}`;
    const deposited = lastItems.reduce((s, i) => s + (i.kind === "deposit" && i.asset === zeroAddress ? i.amount : 0n), 0n);
    const share = tvl !== null ? pct(tvl, deposited) : 0;
    bar.style.width = `${deposited > 0n ? share : 0}%`;
    note.textContent = deposited > 0n ? `${share}% of everything ever deposited is still in the vault` : "No deposits yet";
    return;
  }
  $("[data-hero-label]").textContent = "ETH of yours in the vault";
  $("[data-hero-delta]").textContent = "";
  if (!W.account) {
    num.textContent = "–";
    bar.style.width = "0%";
    note.textContent = "Connect a wallet to see your balance";
    return;
  }
  try {
    const s = await readStatus(W.account);
    if (scope !== "mine") return;
    num.textContent = formatEth(s.balance, 4);
    const share = tvl ? pct(s.balance, tvl) : 0;
    bar.style.width = `${share}%`;
    note.textContent = s.commitment === ZERO32 ? "No active commitment" : `${share}% of the vault · nonce ${s.nonce}${s.intent ? " · announcement pending" : ""}`;
  } catch (e) {
    note.textContent = explain(e);
  }
}

function renderRecent() {
  const box = $("[data-recent]");
  const count = $("[data-recent-count]");
  const mine = W.account ? lastItems.filter((i) => isMine(i.depositor)) : [];
  const list = (W.account ? mine : lastItems).filter((i) => i.kind !== "commitment").slice(0, 5);
  count.textContent = String(mine.filter((i) => i.kind !== "commitment").length);
  show(count, !!W.account && mine.length > 0);
  box.replaceChildren(
    ...(list.length
      ? list.map((i) =>
          h(
            "li",
            {},
            h("span", { class: `dot d-${i.kind}` }),
            h("span", {}, LABEL[i.kind], i.kind === "deposit" || i.kind === "withdraw" ? ` · ${formatEth(i.amount, 4)} ETH` : ""),
            link(txUrl(i.tx), `#${i.block}`),
          ),
        )
      : [h("li", { class: "muted" }, W.account ? "No activity from this wallet yet." : "No vault activity yet.")]),
  );
}

function renderChart() {
  const svg = $("[data-chart]") as unknown as SVGSVGElement;
  const NS = "http://www.w3.org/2000/svg";
  svg.replaceChildren();
  const pts = model.series;
  const note = $("[data-chart-note]");
  const W0 = 300, H0 = 140, pad = 8;
  for (let i = 1; i < 4; i++) {
    const l = document.createElementNS(NS, "line");
    l.setAttribute("x1", "0"); l.setAttribute("x2", String(W0));
    l.setAttribute("y1", String((H0 / 4) * i)); l.setAttribute("y2", String((H0 / 4) * i));
    l.setAttribute("class", "grid");
    svg.append(l);
  }
  if (pts.length === 0) {
    note.textContent = "Appears after the first deposit.";
    return;
  }
  const max = pts.reduce((m, p) => (p.value > m ? p.value : m), 0n) || 1n;
  const xy = [{ x: 0, v: 0n }, ...pts.map((p, i) => ({ x: ((i + 1) / pts.length) * W0, v: p.value }))].map((p) => ({
    x: p.x,
    y: H0 - pad - (Number((p.v * 1000n) / max) / 1000) * (H0 - 2 * pad),
  }));
  const d = xy.map((p, i) => `${i ? "L" : "M"}${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
  const area = document.createElementNS(NS, "path");
  area.setAttribute("d", `${d} L${W0} ${H0} L0 ${H0} Z`);
  area.setAttribute("class", "area");
  const line = document.createElementNS(NS, "path");
  line.setAttribute("d", d);
  line.setAttribute("class", "line");
  const last = xy[xy.length - 1];
  const dot = document.createElementNS(NS, "circle");
  dot.setAttribute("cx", String(last.x - 3)); dot.setAttribute("cy", String(last.y)); dot.setAttribute("r", "3");
  dot.setAttribute("class", "end");
  svg.append(area, line, dot);
  note.textContent = `${formatEth(pts[pts.length - 1].value, 4)} ETH now · peak ${formatEth(max, 4)} · ${pts.length} flows`;
}

// ---------------------------------------------------------------- middle: metrics, accounts, events

function renderMetrics() {
  $("[data-m-withdraw]").textContent = String(model.withdrawals);
  $("[data-m-announce]").textContent = String(model.announcements);
  const active = model.accounts.filter((a) => !a.closed).length;
  $("[data-m-active]").textContent = String(active);
  $("[data-m-accounts]").textContent = String(model.accounts.length);
  $("[data-m-deposits]").textContent = String(model.deposits);
  const dots = [...model.recentAnnouncements, ...Array(5).fill(null)].slice(0, 5) as (boolean | null)[];
  $("[data-m-dots]").replaceChildren(
    ...dots.map((d) => h("i", { class: d === null ? "none" : d ? "done" : "wait", title: d === null ? "" : d ? "revealed" : "pending" })),
  );
  $("[data-n-accounts]").textContent = String(model.accounts.length);
  $("[data-n-events]").textContent = String(lastItems.filter((i) => i.kind !== "commitment").length);
}

function accountCard(a: AccountSummary): HTMLElement {
  const state = a.closed ? "Closed" : a.pending ? "Announced" : "Active";
  const card = h(
    "button",
    { type: "button", class: `acct${selected && a.depositor.toLowerCase() === selected.toLowerCase() ? " on" : ""}` },
    h("span", { class: "acct-top" }, h("span", { class: `tag t-${state.toLowerCase()}` }, state), isMine(a.depositor) ? h("span", { class: "you" }, "you") : null),
    h("span", { class: "acct-addr mono" }, short(a.depositor, 8, 6)),
    h("span", { class: "acct-num" }, formatEth(a.netEth > 0n ? a.netEth : 0n, 4), h("small", {}, " ETH")),
    h("span", { class: "acct-meta muted" }, `${a.deposits} in · ${a.withdrawals} out · block ${a.lastBlock}`),
  );
  card.addEventListener("click", () => void selectAccount(a.depositor));
  return card;
}

function renderAccounts() {
  const box = $("[data-accounts]");
  const list = model.accounts
    .filter((a) => (aFilter === "all" ? true : aFilter === "closed" ? a.closed : !a.closed))
    .filter((a) => !mineOnly() || isMine(a.depositor));
  box.replaceChildren(...(list.length ? list.slice(0, 40).map(accountCard) : [h("p", { class: "muted empty" }, "No accounts yet. They appear after the first deposit.")]));
}

function renderEvents() {
  const box = $("[data-activity]");
  const list = lastItems
    .filter((i) => (filter === "all" ? i.kind !== "commitment" : i.kind === filter))
    .filter((i) => !mineOnly() || isMine(i.depositor));
  box.replaceChildren(...(list.length ? list.slice(0, 80).map(activityRow) : [h("li", { class: "muted empty" }, "No events yet.")]));
}

async function loadActivity() {
  const note = $("[data-graph-status]");
  const seq = ++activitySeq;
  note.textContent = "Reading the chain…";
  try {
    const [items, bal, blk] = await Promise.all([readActivity(), publicClient.getBalance({ address: VAULT }), publicClient.getBlockNumber()]);
    if (seq !== activitySeq) return;
    lastItems = items;
    model = buildModel(items);
    tvl = bal;
    head = blk;
    note.textContent = `Updated ${new Date().toLocaleTimeString()} · block ${blk}`;
    renderMetrics();
    renderAccounts();
    renderEvents();
    renderRecent();
    renderChart();
    void renderHero();
    if (selected) void selectAccount(selected, true);
  } catch (e) {
    if (seq === activitySeq) note.textContent = explain(e);
  }
}

// ---------------------------------------------------------------- drawer

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MARK: Record<string, string> = { withdraw: "✓", announce: "◷", deposit: "↓" };

async function renderTimeline(events: ActivityItem[]) {
  const box = $("[data-timeline]");
  if (!events.length) return box.replaceChildren(h("p", { class: "muted" }, "No events for this account yet."));
  const need = [...new Set(events.map((e) => e.block))].filter((b) => !blockTime.has(b)).slice(0, 60);
  await Promise.all(
    need.map(async (b) => {
      try {
        const blk = await publicClient.getBlock({ blockNumber: b });
        blockTime.set(b, Number(blk.timestamp));
      } catch {
        /* skip blocks the RPC cannot return */
      }
    }),
  );
  const grid = monthGrid(events, (b) => blockTime.get(b));
  const first = events[events.length - 1];
  const firstT = blockTime.get(first.block);
  box.replaceChildren(
    ...[...grid.entries()].map(([year, marks], i) =>
      h(
        "section",
        { class: "year" },
        h("div", { class: "year-head" }, h("h3", {}, String(year)), i === grid.size - 1 && firstT ? h("span", { class: "muted" }, "First event ", h("b", {}, new Date(firstT * 1000).toLocaleDateString())) : null),
        h(
          "div",
          { class: "months" },
          ...marks.map((m, k) => h("div", { class: `mo${m ? ` m-${m}` : ""}`, title: m ?? "" }, h("span", {}, MONTHS[k]), m ? h("i", {}, MARK[m]) : null)),
        ),
      ),
    ),
    h("p", { class: "legend muted" }, h("i", { class: "m-withdraw" }, "✓"), " withdrawal  ", h("i", { class: "m-announce" }, "◷"), " announced  ", h("i", { class: "m-deposit" }, "↓"), " deposit"),
  );
}

async function selectAccount(addr: string, quiet = false) {
  if (!isAddress(addr)) {
    $("[data-status-out]").replaceChildren(h("p", { class: "l-err" }, "Enter a valid 0x address."));
    openDtab("details");
    return;
  }
  const a = getAddress(addr);
  selected = a;
  $("[data-d-tag]").textContent = isMine(a) ? "Your account" : "Account";
  $("[data-d-addr]").replaceChildren(link(addrUrl(a), short(a, 10, 8)));
  show($("[data-d-close]"), !!W.account && !isMine(a));
  if (!quiet) {
    openView("account");
    renderAccounts();
  }
  void loadStatus(a);
  try {
    const s = await readStatus(a);
    if (selected !== a) return;
    $("[data-d-num]").textContent = formatEth(s.balance, 4);
    $("[data-d-nonce]").textContent = String(s.nonce);
    const bar = $("[data-d-bar]");
    const tick = $("[data-d-tick]");
    if (s.intent) {
      const now = BigInt(Math.floor(Date.now() / 1000));
      const done = now - s.intent.timestamp;
      const p = Math.max(0, Math.min(100, Number((done * 100n) / s.ttl)));
      bar.style.width = `${p}%`;
      bar.className = "wait";
      tick.style.left = `${p}%`;
      $("[data-d-bar-l]").textContent = "announced";
      $("[data-d-bar-r]").textContent = `replaceable ${when(s.intent.timestamp + s.ttl)}`;
    } else {
      const p = tvl ? pct(s.balance, tvl) : 0;
      bar.style.width = `${p}%`;
      bar.className = "";
      tick.style.left = `${p}%`;
      $("[data-d-bar-l]").textContent = "0";
      $("[data-d-bar-r]").textContent = tvl !== null ? `vault ${formatEth(tvl, 4)} ETH` : "";
    }
  } catch (e) {
    $("[data-d-num]").textContent = "–";
    $("[data-d-bar-r]").textContent = explain(e);
  }
  const events = model.accounts.find((x) => x.depositor.toLowerCase() === a.toLowerCase())?.events ?? [];
  void renderTimeline(events);
}

function openView(name: "account" | "deposit" | "withdraw") {
  $$("[data-d-view]").forEach((v) => show(v, v.dataset.dView === name));
}
function openDtab(name: string) {
  openView("account");
  $$("[data-dtab]").forEach((b) => b.classList.toggle("on", b.dataset.dtab === name));
  $$("[data-dpane]").forEach((p) => show(p, p.dataset.dpane === name));
}

$$("[data-dtab]").forEach((b) => b.addEventListener("click", () => openDtab(b.dataset.dtab!)));
$$("[data-d-open]").forEach((b) =>
  b.addEventListener("click", () => {
    const v = b.dataset.dOpen!;
    if (v === "record") openDtab("record");
    else openView(v as "deposit" | "withdraw");
    $(".drawer").scrollIntoView({ behavior: "smooth", block: "start" });
  }),
);
$$("[data-d-back]").forEach((b) => b.addEventListener("click", () => openView("account")));
$("[data-d-close]").addEventListener("click", () => W.account && void selectAccount(W.account));

// ---------------------------------------------------------------- controls

$("[data-activity-refresh]").addEventListener("click", () => void loadActivity());
$("[data-activity-mine]").addEventListener("change", () => {
  renderAccounts();
  renderEvents();
});
$$<HTMLButtonElement>("[data-filter]").forEach((b) =>
  b.addEventListener("click", () => {
    filter = b.dataset.filter as typeof filter;
    $$("[data-filter]").forEach((x) => x.classList.toggle("on", x === b));
    renderEvents();
  }),
);
$$<HTMLButtonElement>("[data-afilter]").forEach((b) =>
  b.addEventListener("click", () => {
    aFilter = b.dataset.afilter as typeof aFilter;
    $$("[data-afilter]").forEach((x) => x.classList.toggle("on", x === b));
    renderAccounts();
  }),
);
function openList(name: "accounts" | "events") {
  $$("[data-ltab]").forEach((x) => x.classList.toggle("on", x.dataset.ltab === name));
  show($("[data-accounts]"), name === "accounts");
  show($("[data-filters-accounts]"), name === "accounts");
  show($("[data-activity]"), name === "events");
  show($("[data-filters-events]"), name === "events");
}
$$<HTMLButtonElement>("[data-ltab]").forEach((b) => b.addEventListener("click", () => openList(b.dataset.ltab as "accounts" | "events")));
$("[data-open-events]").addEventListener("click", () => openList("events"));
$$<HTMLButtonElement>("[data-scope]").forEach((b) =>
  b.addEventListener("click", () => {
    scope = b.dataset.scope as typeof scope;
    $$("[data-scope]").forEach((x) => x.classList.toggle("on", x === b));
    void renderHero();
  }),
);

void loadActivity();
void publicClient.getChainId().catch(() => {
  $("[data-graph-status]").textContent = "Cannot reach the Robinhood Chain RPC from this network. If your DNS blocks it, switch DNS (for example 1.1.1.1).";
});

// top nav: Overview / Accounts / Activity switch the list in place (the page itself does not scroll)
const navLinks = $$<HTMLAnchorElement>(".pillnav a[href^='#']");
function markNav(a: HTMLAnchorElement) {
  navLinks.forEach((x) => x.classList.toggle("on", x === a));
}
navLinks.forEach((a) =>
  a.addEventListener("click", (e) => {
    e.preventDefault();
    markNav(a);
    if (a.hasAttribute("data-open-events")) openList("events");
    else openList("accounts");
  }),
);
