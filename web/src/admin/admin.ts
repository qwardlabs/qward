// Admin page: password login (server-side, deploy/admin/server.mjs), token CA + buy link, buyback on the launchpad curve.
import "./admin.css";
import { type Address, type EIP1193Provider, type Hex, type WalletClient, createWalletClient, custom, formatEther, formatUnits, getAddress, isAddress, parseAbi, parseAbiItem, parseEther } from "viem";
import { explain, publicClient, robinhood, txUrl } from "../app/chain";
import { WC_PROJECT_ID, connectWalletConnect, qrDataUrl } from "../app/walletconnect";

const $ = <T extends HTMLElement = HTMLElement>(s: string) => document.querySelector<T>(s)!;
const show = (el: HTMLElement, on: boolean) => (el.hidden = !on);
const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;
function msg(sel: string, text: string, kind: "" | "ok" | "err" = "") {
  const el = $(sel);
  el.textContent = text;
  el.className = `msg ${kind}`;
}

// ---------------------------------------------------------------- server
async function api(path: string, body?: unknown) {
  const r = await fetch(`/api/admin${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const text = await r.text();
  const data = text ? JSON.parse(text) : {};
  if (!r.ok) throw Object.assign(new Error(data.error || `HTTP ${r.status}`), { status: r.status });
  return data;
}

interface TokenInfo {
  ca: string;
  curve: string;
  name: string;
  symbol: string;
  graduated: boolean;
  buy_url?: string;
}
let live: Partial<TokenInfo> = {};

async function loadLive() {
  try {
    const r = await fetch("/token.json", { cache: "no-store" });
    live = r.ok ? await r.json() : {};
  } catch {
    live = {};
  }
  $("[data-live-ca]").textContent = live.ca ? `${live.ca}${live.symbol ? ` (${live.symbol})` : ""}` : "belum diisi";
  $("[data-live-buy]").textContent = live.buy_url || "belum diisi";
  const f = $<HTMLFormElement>("[data-token-form]");
  (f.elements.namedItem("ca") as HTMLInputElement).value ||= live.ca ?? "";
  (f.elements.namedItem("buy_url") as HTMLInputElement).value ||= live.buy_url ?? "";
  void loadCurve();
}

async function enterPanel() {
  show($("[data-login]"), false);
  show($("[data-panel]"), true);
  show($("[data-logout]"), true);
  await loadLive();
}

$<HTMLFormElement>("[data-login-form]").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = (e.target as HTMLFormElement).elements.namedItem("password") as HTMLInputElement;
  msg("[data-login-msg]", "Memeriksa…");
  try {
    await api("/login", { password: input.value });
    input.value = "";
    msg("[data-login-msg]", "");
    await enterPanel();
  } catch (err) {
    msg("[data-login-msg]", (err as Error).message, "err");
  }
});

$("[data-logout]").addEventListener("click", async () => {
  await api("/logout", {}).catch(() => undefined);
  location.reload();
});

// ---------------------------------------------------------------- token form
const tokenForm = $<HTMLFormElement>("[data-token-form]");
const field = (n: string) => tokenForm.elements.namedItem(n) as HTMLInputElement;
let checkedCa = "";

function resetCheck() {
  checkedCa = "";
  $<HTMLButtonElement>("[data-save]").disabled = !(field("ca").value.trim() === "" && field("buy_url").value.trim() === "");
  show($("[data-check-out]"), false);
}
field("ca").addEventListener("input", resetCheck);

$("[data-check]").addEventListener("click", async () => {
  const ca = field("ca").value.trim();
  const out = $("[data-check-out]");
  msg("[data-token-msg]", "Mengecek di chain…");
  try {
    const info: TokenInfo = await api("/token/check", { ca });
    checkedCa = ca.toLowerCase();
    out.innerHTML = "";
    const line = (k: string, v: string, cls = "") => {
      const d = document.createElement("div");
      d.innerHTML = `<span class="muted">${k}</span> <b class="${cls}"></b>`;
      d.querySelector("b")!.textContent = v;
      out.appendChild(d);
    };
    line("Launchpad", "✓ token asli dari factory launchpad", "ok");
    line("Nama", `${info.name} (${info.symbol})`);
    line("Curve", info.curve);
    line("Status", info.graduated ? "sudah graduated (Uniswap v4)" : "masih di bonding curve");
    show(out, true);
    $<HTMLButtonElement>("[data-save]").disabled = false;
    msg("[data-token-msg]", "Cocok. Periksa nama dan simbolnya, lalu simpan.", "ok");
  } catch (err) {
    show(out, false);
    msg("[data-token-msg]", (err as Error).message, "err");
  }
});

tokenForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const ca = field("ca").value.trim();
  const buy_url = field("buy_url").value.trim();
  if (ca && ca.toLowerCase() !== checkedCa) return msg("[data-token-msg]", "Klik \"Cek di chain\" dulu untuk CA ini.", "err");
  msg("[data-token-msg]", "Menyimpan…");
  try {
    await api("/token", { ca, buy_url });
    msg("[data-token-msg]", ca ? "Tersimpan. Website sudah memakai CA ini." : "CA dan link dikosongkan.", "ok");
    field("ca").value = "";
    field("buy_url").value = "";
    resetCheck();
    await loadLive();
  } catch (err) {
    msg("[data-token-msg]", (err as Error).message, "err");
  }
});

// ---------------------------------------------------------------- wallet
interface Wallet6963 {
  info: { uuid: string; name: string; icon: string };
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

async function ensureChain(p: EIP1193Provider) {
  const id = parseInt((await p.request({ method: "eth_chainId" })) as string, 16);
  if (id === robinhood.id) return;
  try {
    await p.request({ method: "wallet_switchEthereumChain", params: [{ chainId: CHAIN_HEX }] });
  } catch (e) {
    if ((e as { code?: number }).code !== 4902) throw e;
    await p.request({
      method: "wallet_addEthereumChain",
      params: [{ chainId: CHAIN_HEX, chainName: robinhood.name, nativeCurrency: robinhood.nativeCurrency, rpcUrls: [...robinhood.rpcUrls.default.http], blockExplorerUrls: [robinhood.blockExplorers!.default.url] }],
    });
  }
}

async function connectWith(p: EIP1193Provider) {
  const accounts = (await p.request({ method: "eth_requestAccounts" })) as string[];
  if (!accounts?.length) throw new Error("Wallet tidak memberi akun.");
  await ensureChain(p);
  W.provider = p;
  W.account = getAddress(accounts[0]);
  W.client = createWalletClient({ chain: robinhood, transport: custom(p), account: W.account });
  p.on?.("accountsChanged", (a: string[]) => {
    if (W.provider !== p) return;
    if (!a.length) return location.reload();
    W.account = getAddress(a[0]);
    W.client = createWalletClient({ chain: robinhood, transport: custom(p), account: W.account });
    void refresh();
  });
  $("[data-connect]").textContent = short(W.account);
  show($("[data-wallets]"), false);
  await refresh();
}

function walletButton(label: string, icon: string | null, onClick: () => void) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "pill wallet";
  if (icon) {
    const i = document.createElement("img");
    i.src = icon;
    i.alt = "";
    b.appendChild(i);
  }
  b.append(label);
  b.addEventListener("click", onClick);
  return b;
}

async function pairPhone(box: HTMLElement) {
  const wrap = document.createElement("div");
  wrap.className = "wc";
  const img = document.createElement("img");
  img.alt = "QR WalletConnect";
  const note = document.createElement("p");
  note.className = "muted";
  note.textContent = "Menyiapkan QR…";
  wrap.append(img, note);
  box.replaceChildren(wrap);
  show(box, true);
  try {
    const p = await connectWalletConnect(async (uri) => {
      img.src = await qrDataUrl(uri);
      note.textContent = "Scan dengan wallet di HP (Robinhood Chain harus sudah ditambahkan).";
    });
    await connectWith(p);
  } catch (e) {
    note.textContent = explain(e);
  }
}

$("[data-connect]").addEventListener("click", () => {
  const box = $("[data-wallets]");
  const injected = (window as unknown as { ethereum?: EIP1193Provider }).ethereum;
  const list = [...discovered.values()];
  const run = (p: EIP1193Provider) => connectWith(p).catch((e) => msg("[data-bb-msg]", explain(e), "err"));
  const buttons: HTMLElement[] = list.map((w) => walletButton(w.info.name, w.info.icon, () => void run(w.provider)));
  if (!list.length && injected) buttons.push(walletButton("Browser wallet", null, () => void run(injected)));
  if (WC_PROJECT_ID) buttons.push(walletButton("WalletConnect (HP)", null, () => void pairPhone(box)));
  if (!buttons.length) {
    box.replaceChildren(Object.assign(document.createElement("p"), { className: "muted", textContent: "Tidak ada wallet di browser ini." }));
  } else box.replaceChildren(...buttons);
  show(box, true);
});

// ---------------------------------------------------------------- buyback
const CURVE_ABI = parseAbi([
  "function buy(uint256 quoteIn, uint256 minTokensOut, address recipient) payable returns (uint256)",
  "function graduated() view returns (bool)",
  "function token() view returns (address)",
  "function launchedAt() view returns (uint256)",
]);
const ERC20_ABI = parseAbi(["function balanceOf(address) view returns (uint256)", "function symbol() view returns (string)"]);
const CURVE_BUY = parseAbiItem("event CurveBuy(address indexed buyer, address indexed recipient, uint256 quoteIn, uint256 tokensOut, uint256 fee, uint256 extra)");

let curve: Address | null = null;
let token: Address | null = null;
let graduated = false;
let quote: { amount: bigint; out: bigint; min: bigint } | null = null;
const bbForm = $<HTMLFormElement>("[data-bb-form]");
const bbField = (n: string) => bbForm.elements.namedItem(n) as HTMLInputElement;
const fmtTok = (v: bigint) => Number(formatUnits(v, 18)).toLocaleString("en-US", { maximumFractionDigits: 2 });

async function loadCurve() {
  curve = live.curve && isAddress(live.curve) ? getAddress(live.curve) : null;
  token = live.ca && isAddress(live.ca) ? getAddress(live.ca) : null;
  $("[data-bb-token]").textContent = token ? `${live.symbol ?? ""} ${short(token)}` : "isi CA dulu";
  if (!curve || !token) {
    $("[data-bb-status]").textContent = "–";
    return syncButtons();
  }
  graduated = await publicClient.readContract({ address: curve, abi: CURVE_ABI, functionName: "graduated" });
  $("[data-bb-status]").textContent = graduated ? "graduated: buyback lewat launchpad" : "bonding curve";
  syncButtons();
  await refresh();
}

function syncButtons() {
  const ready = Boolean(curve && W.account && !graduated);
  $<HTMLButtonElement>("[data-bb-quote-btn]").disabled = !ready;
  $<HTMLButtonElement>("[data-bb-buy]").disabled = !(ready && quote);
  if (graduated && live.buy_url) msg("[data-bb-msg]", `Token sudah graduated ke Uniswap v4. Buyback lewat ${live.buy_url}`);
}

async function refresh() {
  if (!W.account) return syncButtons();
  $("[data-bb-wallet]").textContent = short(W.account);
  const eth = await publicClient.getBalance({ address: W.account });
  $("[data-bb-eth]").textContent = `${Number(formatEther(eth)).toFixed(5)} ETH`;
  if (token) {
    const bal = await publicClient.readContract({ address: token, abi: ERC20_ABI, functionName: "balanceOf", args: [W.account] });
    $("[data-bb-bal]").textContent = `${fmtTok(bal)} ${live.symbol ?? ""}`;
  }
  syncButtons();
  void history();
}

function clearQuote() {
  quote = null;
  show($("[data-bb-quote]"), false);
  syncButtons();
}
bbField("amount").addEventListener("input", clearQuote);
(bbForm.elements.namedItem("slip") as HTMLSelectElement).addEventListener("change", clearQuote);

async function makeQuote() {
  if (!curve || !W.account) throw new Error("Connect wallet dan isi CA dulu.");
  const raw = bbField("amount").value.trim().replace(",", ".");
  if (!/^\d*\.?\d+$/.test(raw)) throw new Error("Isi jumlah ETH, misalnya 0.01");
  const amount = parseEther(raw);
  if (amount <= 0n) throw new Error("Jumlah harus lebih dari 0.");
  const slip = BigInt((bbForm.elements.namedItem("slip") as HTMLSelectElement).value);
  const launched = await publicClient.readContract({ address: curve, abi: CURVE_ABI, functionName: "launchedAt" });
  if (BigInt(Math.floor(Date.now() / 1000)) - launched < 120n) throw new Error("Token baru diluncurkan kurang dari 2 menit lalu; launchpad mengenakan snipe tax tinggi di awal. Tunggu sebentar.");
  const { result } = await publicClient.simulateContract({ address: curve, abi: CURVE_ABI, functionName: "buy", args: [amount, 0n, W.account], value: amount, account: W.account });
  const out = result as bigint;
  const min = (out * (10_000n - slip)) / 10_000n;
  quote = { amount, out, min };
  const box = $("[data-bb-quote]");
  box.innerHTML = "";
  for (const [k, v] of [
    ["Bayar", `${formatEther(amount)} ETH (termasuk fee curve)`],
    ["Perkiraan dapat", `${fmtTok(out)} ${live.symbol ?? ""}`],
    ["Minimal diterima", `${fmtTok(min)} ${live.symbol ?? ""}`],
    ["Penerima", `${short(W.account)} (wallet ini)`],
  ]) {
    const d = document.createElement("div");
    d.innerHTML = `<span class="muted"></span> <b></b>`;
    d.querySelector("span")!.textContent = k;
    d.querySelector("b")!.textContent = v;
    box.appendChild(d);
  }
  show(box, true);
  syncButtons();
}

$("[data-bb-quote-btn]").addEventListener("click", async () => {
  msg("[data-bb-msg]", "Menghitung…");
  try {
    await makeQuote();
    msg("[data-bb-msg]", "Cek angkanya, lalu klik Buyback dan setujui di wallet.");
  } catch (e) {
    clearQuote();
    msg("[data-bb-msg]", explain(e), "err");
  }
});

bbForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!quote || !curve || !W.account || !W.client) return;
  const q = quote;
  $<HTMLButtonElement>("[data-bb-buy]").disabled = true;
  try {
    msg("[data-bb-msg]", "Simulasi ulang…");
    const { request } = await publicClient.simulateContract({ address: curve, abi: CURVE_ABI, functionName: "buy", args: [q.amount, q.min, W.account], value: q.amount, account: W.account });
    msg("[data-bb-msg]", "Setujui transaksi di wallet…");
    const hash = (await W.client.writeContract({ ...request, account: W.account, chain: robinhood })) as Hex;
    msg("[data-bb-msg]", "Menunggu konfirmasi…");
    const r = await publicClient.waitForTransactionReceipt({ hash, timeout: 180_000 });
    if (r.status !== "success") throw new Error(`Transaksi gagal: ${hash}`);
    const el = $("[data-bb-msg]");
    el.className = "msg ok";
    el.replaceChildren("Buyback berhasil. ", Object.assign(document.createElement("a"), { href: txUrl(hash), target: "_blank", rel: "noopener", textContent: "Lihat transaksi" }));
    clearQuote();
    bbField("amount").value = "";
    await refresh();
  } catch (err) {
    msg("[data-bb-msg]", explain(err), "err");
    syncButtons();
  }
});

async function history() {
  const list = $("[data-bb-hist]");
  if (!curve || !W.account) return;
  try {
    const head = await publicClient.getBlockNumber();
    const logs = await publicClient.getLogs({ address: curve, event: CURVE_BUY, args: { recipient: W.account }, fromBlock: head > 9_900_000n ? head - 9_900_000n : 0n, toBlock: head });
    if (!logs.length) return list.replaceChildren(Object.assign(document.createElement("li"), { className: "muted", textContent: "Belum ada buyback dari wallet ini." }));
    list.replaceChildren(
      ...logs.slice(-20).reverse().map((l) => {
        const li = document.createElement("li");
        const spent = (l.args.quoteIn ?? 0n) + (l.args.fee ?? 0n);
        li.append(`${Number(formatEther(spent)).toFixed(5)} ETH → ${fmtTok(l.args.tokensOut ?? 0n)} ${live.symbol ?? ""}`);
        li.appendChild(Object.assign(document.createElement("a"), { href: txUrl(l.transactionHash!), target: "_blank", rel: "noopener", textContent: `#${l.blockNumber}` }));
        return li;
      }),
    );
  } catch (e) {
    list.replaceChildren(Object.assign(document.createElement("li"), { className: "muted", textContent: `Riwayat belum bisa dibaca: ${explain(e)}` }));
  }
}

// ---------------------------------------------------------------- start
(async () => {
  try {
    await api("/session");
    await enterPanel();
  } catch {
    show($("[data-login]"), true);
  }
})();
