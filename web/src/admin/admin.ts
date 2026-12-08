// Admin page: password login (server-side, deploy/admin/server.mjs), token CA + buy link, buyback on the launchpad V2 (automatic, on-chain) and manual buys on the bonding curve.
import "./admin.css";
import { QWARD_VAULT_INITCODE } from "./vault-initcode";
import { VAULT_ADDRESS } from "../config";
import { encodeAbiParameters, encodeFunctionData, keccak256, type Address, type EIP1193Provider, type Hex, type WalletClient, createWalletClient, custom, formatEther, formatUnits, getAddress, isAddress, parseAbi, parseAbiItem, parseEther } from "viem";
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
  void loadV2();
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
/** Gas limit (+25%) and fee caps filled in by the page, so the wallet does not need to estimate them itself. */
async function txGas(req: { account: Address; to?: Address; data?: Hex; value?: bigint }) {
  const [gas, fees] = await Promise.all([publicClient.estimateGas(req), publicClient.estimateFeesPerGas()]);
  return { gas: (gas * 125n) / 100n, maxFeePerGas: fees.maxFeePerGas * 2n, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
}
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
  // Use an already-authorized account first: some wallets reject a repeated eth_requestAccounts outright.
  let accounts = ((await p.request({ method: "eth_accounts" }).catch(() => [])) as string[]) ?? [];
  if (!accounts.length) accounts = (await p.request({ method: "eth_requestAccounts" })) as string[];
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

// ---------------------------------------------------------------- buyback (manual, bonding curve)
const syncV2Safe = () => {
  try {
    syncV2();
  } catch {
    /* V2 card not loaded yet */
  }
};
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
let nativePair = true;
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
  nativePair = await publicClient.readContract({ address: curve, abi: parseAbi(["function isNativeQuote() view returns (bool)"]), functionName: "isNativeQuote" }).catch(() => true);
  $("[data-bb-status]").textContent = graduated ? "graduated: buyback otomatis lewat pool" : "bonding curve";
  syncButtons();
  await refresh();
}

function syncButtons() {
  const ready = Boolean(curve && W.account && !graduated && nativePair);
  if (!nativePair) msg("[data-bb-msg]", "Token ini dipasangkan dengan token lain, bukan ETH. Buy dengan ETH tidak tersedia.");
  $<HTMLButtonElement>("[data-bb-buy]").disabled = !(ready && quote);
  if (graduated && live.buy_url) msg("[data-bb-msg]", `Token sudah graduated ke Uniswap v4. Beli lewat ${live.buy_url}`);
}

async function refresh() {
  syncV2Safe();
  void syncDeploy();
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
  $("[data-bb-est]").textContent = "≈ –";
  syncButtons();
}

// A quiet guard, not a setting: the buy reverts if the price moves more than this between estimate and inclusion.
const GUARD_BPS = 500n;
let estTimer: number | undefined;

async function estimate() {
  if (!curve || !W.account) return clearQuote();
  const raw = bbField("amount").value.trim().replace(",", ".");
  if (!/^\d*\.?\d+$/.test(raw)) return clearQuote();
  const amount = parseEther(raw);
  if (amount <= 0n) return clearQuote();
  try {
    const { result } = await publicClient.simulateContract({ address: curve, abi: CURVE_ABI, functionName: "buy", args: [amount, 0n, W.account], value: amount, account: W.account });
    const out = result as bigint;
    quote = { amount, out, min: (out * (10_000n - GUARD_BPS)) / 10_000n };
    $("[data-bb-est]").textContent = `≈ ${fmtTok(out)} ${live.symbol ?? ""}`;
    msg("[data-bb-msg]", "");
  } catch (e) {
    quote = null;
    $("[data-bb-est]").textContent = "≈ –";
    msg("[data-bb-msg]", explain(e), "err");
  }
  syncButtons();
}
const scheduleEstimate = () => {
  quote = null;
  syncButtons();
  window.clearTimeout(estTimer);
  estTimer = window.setTimeout(() => void estimate(), 350);
};
bbField("amount").addEventListener("input", scheduleEstimate);
document.querySelectorAll<HTMLButtonElement>("[data-amt]").forEach((b) =>
  b.addEventListener("click", () => {
    bbField("amount").value = b.dataset.amt!;
    scheduleEstimate();
  }),
);

bbForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!quote || !curve || !W.account || !W.client) return;
  const q = quote;
  $<HTMLButtonElement>("[data-bb-buy]").disabled = true;
  try {
    const launched = await publicClient.readContract({ address: curve, abi: CURVE_ABI, functionName: "launchedAt" });
    if (BigInt(Math.floor(Date.now() / 1000)) - launched < 120n) throw new Error("Token baru diluncurkan kurang dari 2 menit lalu; ada snipe tax tinggi di awal. Tunggu sebentar.");
    const { request } = await publicClient.simulateContract({ address: curve, abi: CURVE_ABI, functionName: "buy", args: [q.amount, q.min, W.account], value: q.amount, account: W.account });
    msg("[data-bb-msg]", "Setujui transaksi di wallet…");
    const g = await txGas({ account: W.account, to: curve, data: encodeFunctionData({ abi: CURVE_ABI, functionName: "buy", args: [q.amount, q.min, W.account] }), value: q.amount });
    const hash = (await W.client.writeContract({ ...request, account: W.account, chain: robinhood, ...g } as never)) as Hex;
    msg("[data-bb-msg]", "Menunggu konfirmasi…");
    const r = await publicClient.waitForTransactionReceipt({ hash, timeout: 180_000 });
    if (r.status !== "success") throw new Error(`Transaksi gagal: ${hash}`);
    const el = $("[data-bb-msg]");
    el.className = "msg ok";
    el.replaceChildren("Buy berhasil. ", Object.assign(document.createElement("a"), { href: txUrl(hash), target: "_blank", rel: "noopener", textContent: "Lihat transaksi" }));
    bbField("amount").value = "";
    clearQuote();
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


// ---------------------------------------------------------------- buyback V2 (automatic, on-chain)
const FACTORY: Address = "0x7ed598bcef8bd9edd8c97a195c6d13f40801ec7e";
const FACTORY_ABI = parseAbi([
  "function getLaunchedToken(address) view returns ((address token,address curve,address deployer,address creatorFeeRecipient,address pairToken,uint256 graduationThreshold,uint24 poolFee,int24 tickSpacing,uint16 creatorTaxBps,bool buybackEnabled,uint8 phase,uint256 sweptQuote,uint256 sweptTokens,uint256 sweptAt,bool exists))",
  "function getLaunchFeePolicy(address) view returns ((address protocolFeeRecipient,uint16 protocolFeeShareBps,uint16 buybackBurnBps,uint16 hookFeeBps,uint16 maxInternalPriceImpactBps))",
  "function setBuybackEnabled(address token, bool enabled)",
  "function buybackVault() view returns (address)",
  "function memeHook() view returns (address)",
]);
const V2_CURVE_ABI = parseAbi(["function buybackQuoteBalance() view returns (uint256)", "function realQuoteReserve() view returns (uint256)"]);
const HOOK_ABI = parseAbi(["function pendingBuyback(bytes32, address) view returns (uint256)"]);
const VAULT_ABI = parseAbi([
  "function totalLocked(address) view returns (uint256)",
  "function vestedAmount(address) view returns (uint256)",
  "function releasable(address) view returns (uint256)",
  "function totalReleased(address) view returns (uint256)",
  "function release(address token) returns (uint256)",
]);
const PHASE = ["bonding curve", "swept", "graduated (Uniswap v4)", "rescued"];
const ZERO: Address = "0x0000000000000000000000000000000000000000";
type Launch = { curve: Address; creatorFeeRecipient: Address; pairToken: Address; graduationThreshold: bigint; poolFee: number; tickSpacing: number; creatorTaxBps: number; buybackEnabled: boolean; phase: number; exists: boolean };
let v2: Launch | null = null;
let v2Vault: Address | null = null;
let v2Releasable = 0n;
const fmtQ = (v: bigint, pair: Address) => (pair === ZERO ? `${Number(formatEther(v)).toFixed(5)} ETH` : `${Number(formatUnits(v, 18)).toFixed(4)} (pair ${short(pair)})`);
const set = (sel: string, text: string) => ($(sel).textContent = text);

function poolId(tok: Address, l: Launch): Hex {
  const [c0, c1] = BigInt(tok) < BigInt(l.pairToken) ? [tok, l.pairToken] : [l.pairToken, tok];
  return keccak256(encodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint24" }, { type: "int24" }, { type: "address" }], [c0, c1, l.poolFee, l.tickSpacing, v2Hook!]));
}
let v2Hook: Address | null = null;

async function loadV2() {
  const tok = live.ca && isAddress(live.ca) ? getAddress(live.ca) : null;
  v2 = null;
  if (!tok) {
    set("[data-v2-phase]", "isi CA dulu");
    return syncV2();
  }
  try {
    const [rec, pol, vault, hook] = await Promise.all([
      publicClient.readContract({ address: FACTORY, abi: FACTORY_ABI, functionName: "getLaunchedToken", args: [tok] }),
      publicClient.readContract({ address: FACTORY, abi: FACTORY_ABI, functionName: "getLaunchFeePolicy", args: [tok] }),
      publicClient.readContract({ address: FACTORY, abi: FACTORY_ABI, functionName: "buybackVault" }),
      publicClient.readContract({ address: FACTORY, abi: FACTORY_ABI, functionName: "memeHook" }),
    ]);
    if (!rec.exists) throw new Error("CA ini bukan token launchpad V2.");
    v2 = rec as unknown as Launch;
    v2Vault = vault;
    v2Hook = hook;
    set("[data-v2-phase]", PHASE[v2.phase] ?? String(v2.phase));
    set("[data-v2-on]", v2.buybackEnabled ? "aktif" : "mati");
    set("[data-v2-creator]", short(v2.creatorFeeRecipient));
    set("[data-v2-tax]", `${(v2.creatorTaxBps / 100).toFixed(2)}%`);
    set("[data-v2-bps]", `${(pol.buybackBurnBps / 100).toFixed(2)}%`);
    if (v2.phase === 0) {
      const [pend, real] = await Promise.all([
        publicClient.readContract({ address: v2.curve, abi: V2_CURVE_ABI, functionName: "buybackQuoteBalance" }),
        publicClient.readContract({ address: v2.curve, abi: V2_CURVE_ABI, functionName: "realQuoteReserve" }),
      ]);
      set("[data-v2-pending]", fmtQ(pend, v2.pairToken));
      const pct = v2.graduationThreshold > 0n ? Number((real * 10_000n) / v2.graduationThreshold) / 100 : 0;
      set("[data-v2-grad]", `${Math.min(pct, 100).toFixed(2)}% (${fmtQ(real, v2.pairToken)} / ${fmtQ(v2.graduationThreshold, v2.pairToken)})`);
    } else {
      const pend = await publicClient.readContract({ address: hook, abi: HOOK_ABI, functionName: "pendingBuyback", args: [poolId(tok, v2), v2.pairToken] }).catch(() => null);
      set("[data-v2-pending]", pend === null ? "–" : fmtQ(pend, v2.pairToken));
      set("[data-v2-grad]", "selesai");
    }
    const [locked, vested, rel, released] = await Promise.all(
      (["totalLocked", "vestedAmount", "releasable", "totalReleased"] as const).map((fn) => publicClient.readContract({ address: vault, abi: VAULT_ABI, functionName: fn, args: [tok] })),
    );
    v2Releasable = rel;
    const sym = live.symbol ?? "";
    set("[data-v2-locked]", `${fmtTok(locked)} ${sym}`);
    set("[data-v2-vested]", `${fmtTok(vested)} ${sym}`);
    set("[data-v2-releasable]", `${fmtTok(rel)} ${sym}`);
    set("[data-v2-released]", `${fmtTok(released)} ${sym}`);
    msg("[data-v2-msg]", "");
  } catch (e) {
    msg("[data-v2-msg]", explain(e), "err");
  }
  syncV2();
}

function syncV2() {
  const isCreator = Boolean(v2 && W.account && v2.creatorFeeRecipient.toLowerCase() === W.account.toLowerCase());
  const t = $<HTMLButtonElement>("[data-v2-toggle]");
  t.textContent = v2?.buybackEnabled ? "Matikan buyback" : "Nyalakan buyback";
  t.disabled = !isCreator || !v2 || v2.phase === 1 || v2.phase === 3;
  $<HTMLButtonElement>("[data-v2-release]").disabled = !isCreator || v2Releasable === 0n;
  if (v2 && W.account && !isCreator) msg("[data-v2-msg]", `Wallet ini bukan penerima fee creator (${short(v2.creatorFeeRecipient)}). Status tetap bisa dilihat, tapi tombolnya hanya aktif untuk wallet itu.`);
}

async function sendV2(label: string, req: Parameters<typeof publicClient.simulateContract>[0]) {
  if (!W.account || !W.client) throw new Error("Connect wallet dulu.");
  msg("[data-v2-msg]", "Simulasi…");
  const { request } = await publicClient.simulateContract({ ...req, account: W.account } as never);
  msg("[data-v2-msg]", "Setujui transaksi di wallet…");
  const r0 = request as unknown as { address: Address; abi: never; functionName: string; args?: readonly unknown[]; value?: bigint };
  const g = await txGas({ account: W.account, to: r0.address, data: encodeFunctionData({ abi: r0.abi, functionName: r0.functionName, args: r0.args } as never), value: r0.value });
  const hash = (await W.client.writeContract({ ...(request as object), account: W.account, chain: robinhood, ...g } as never)) as Hex;
  msg("[data-v2-msg]", "Menunggu konfirmasi…");
  const r = await publicClient.waitForTransactionReceipt({ hash, timeout: 180_000 });
  if (r.status !== "success") throw new Error(`Transaksi gagal: ${hash}`);
  const el = $("[data-v2-msg]");
  el.className = "msg ok";
  el.replaceChildren(`${label} berhasil. `, Object.assign(document.createElement("a"), { href: txUrl(hash), target: "_blank", rel: "noopener", textContent: "Lihat transaksi" }));
}

$("[data-v2-reload]").addEventListener("click", () => void loadV2());
$("[data-v2-toggle]").addEventListener("click", async () => {
  if (!v2 || !live.ca) return;
  const on = !v2.buybackEnabled;
  try {
    await sendV2(on ? "Buyback dinyalakan" : "Buyback dimatikan", { address: FACTORY, abi: FACTORY_ABI, functionName: "setBuybackEnabled", args: [getAddress(live.ca), on] } as never);
    await loadV2();
  } catch (e) {
    msg("[data-v2-msg]", explain(e), "err");
  }
});
$("[data-v2-release]").addEventListener("click", async () => {
  if (!v2Vault || !live.ca) return;
  try {
    await sendV2("Klaim vesting", { address: v2Vault, abi: VAULT_ABI, functionName: "release", args: [getAddress(live.ca)] } as never);
    await loadV2();
  } catch (e) {
    msg("[data-v2-msg]", explain(e), "err");
  }
});


// ---------------------------------------------------------------- deploy QwardVault
$("[data-dv-current]").textContent = short(VAULT_ADDRESS);
async function syncDeploy() {
  const btn = $<HTMLButtonElement>("[data-dv-go]");
  btn.disabled = !W.account;
  if (!W.account) return;
  $("[data-dv-wallet]").textContent = short(W.account);
  try {
    const [gas, price] = await Promise.all([publicClient.estimateGas({ account: W.account, data: QWARD_VAULT_INITCODE }), publicClient.getGasPrice()]);
    $("[data-dv-gas]").textContent = `${gas.toLocaleString("en-US")} gas ≈ ${Number(formatEther(gas * price)).toFixed(6)} ETH`;
  } catch (e) {
    $("[data-dv-gas]").textContent = explain(e);
  }
}
$("[data-dv-go]").addEventListener("click", async () => {
  if (!W.account || !W.client) return;
  const btn = $<HTMLButtonElement>("[data-dv-go]");
  btn.disabled = true;
  try {
    msg("[data-dv-msg]", "Setujui deploy di wallet…");
    const g = await txGas({ account: W.account, data: QWARD_VAULT_INITCODE });
    const hash = (await W.client.sendTransaction({ account: W.account, chain: robinhood, data: QWARD_VAULT_INITCODE, ...g })) as Hex;
    msg("[data-dv-msg]", "Menunggu konfirmasi…");
    const r = await publicClient.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== "success" || !r.contractAddress) throw new Error(`Deploy gagal: ${hash}`);
    const code = await publicClient.getCode({ address: r.contractAddress });
    if (!code || code === "0x") throw new Error("Kontrak tidak ditemukan setelah deploy.");
    const el = $("[data-dv-msg]");
    el.className = "msg ok";
    el.replaceChildren("Deploy berhasil. ", Object.assign(document.createElement("a"), { href: txUrl(hash), target: "_blank", rel: "noopener", textContent: "Lihat transaksi" }));
    const out = $("[data-dv-out]");
    out.innerHTML = "";
    for (const [k, v] of [["Alamat vault baru", r.contractAddress], ["Block", String(r.blockNumber)]]) {
      const d = document.createElement("div");
      d.innerHTML = '<span class="muted"></span> <b class="mono"></b>';
      d.querySelector("span")!.textContent = k;
      d.querySelector("b")!.textContent = v;
      out.appendChild(d);
    }
    show(out, true);
  } catch (e) {
    msg("[data-dv-msg]", explain(e), "err");
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------- start
(async () => {
  try {
    await api("/session");
    await enterPanel();
  } catch {
    show($("[data-login]"), true);
  }
})();
