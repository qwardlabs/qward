// WalletConnect: lets a phone wallet sign for the app (needed in the desktop app, where browser extensions do
// not exist, and handy in the browser too). Loaded on demand. The wallet only sees eth_sendTransaction requests;
// reads still go to the public RPC. No key, salt or record ever leaves this machine.

import type { EIP1193Provider } from "viem";
import { robinhood } from "./chain";

/** Public WalletConnect Cloud project id (not a secret). Empty: the WalletConnect option is hidden. */
export const WC_PROJECT_ID: string = import.meta.env.VITE_WC_PROJECT_ID ?? "";

const CAIP = `eip155:${robinhood.id}`;
const HEX_CHAIN = `0x${robinhood.id.toString(16)}`;
const WALLET_METHODS = ["eth_sendTransaction", "personal_sign", "eth_signTypedData_v4"];

type UP = Awaited<ReturnType<typeof import("@walletconnect/universal-provider").default.init>>;
let up: UP | undefined;

async function provider(): Promise<UP> {
  if (up) return up;
  const { default: UniversalProvider } = await import("@walletconnect/universal-provider");
  up = await UniversalProvider.init({
    projectId: WC_PROJECT_ID,
    telemetryEnabled: false, // no usage pings to WalletConnect
    metadata: {
      name: "Qward",
      description: "Non-custodial hash-commitment vault on Robinhood Chain",
      url: "https://qwardlabs.com",
      icons: ["https://qwardlabs.com/logo.svg"],
    },
  });
  return up;
}

function accountsOf(p: UP): string[] {
  const list = p.session?.namespaces?.eip155?.accounts ?? [];
  return list.filter((a) => a.startsWith(`${CAIP}:`)).map((a) => a.slice(CAIP.length + 1));
}

/** EIP-1193 view of the WalletConnect session, pinned to Robinhood Chain. */
function asEip1193(p: UP): EIP1193Provider {
  const listeners = new Map<string, Set<(...a: unknown[]) => void>>();
  const emit = (ev: string, ...a: unknown[]) => listeners.get(ev)?.forEach((f) => f(...a));
  p.on("session_delete", () => emit("accountsChanged", []));
  p.on("session_update", () => emit("accountsChanged", accountsOf(p)));
  const eip = {
    async request({ method, params }: { method: string; params?: unknown }) {
      switch (method) {
        case "eth_requestAccounts":
        case "eth_accounts":
          return accountsOf(p);
        case "eth_chainId":
          return HEX_CHAIN;
        case "wallet_switchEthereumChain":
        case "wallet_addEthereumChain": {
          const id = (params as [{ chainId: string }] | undefined)?.[0]?.chainId;
          if (id && parseInt(id, 16) === robinhood.id) return null;
          throw Object.assign(new Error("This connection is for Robinhood Chain only."), { code: 4902 });
        }
        default:
          return p.request({ method, params: params as unknown[] }, CAIP);
      }
    },
    on(ev: string, fn: (...a: unknown[]) => void) {
      if (!listeners.has(ev)) listeners.set(ev, new Set());
      listeners.get(ev)!.add(fn);
    },
    removeListener(ev: string, fn: (...a: unknown[]) => void) {
      listeners.get(ev)?.delete(fn);
    },
  };
  return eip as unknown as EIP1193Provider;
}

/** An existing session from a previous run, if the wallet still has it. */
export async function resumeWalletConnect(): Promise<EIP1193Provider | null> {
  if (!WC_PROJECT_ID) return null;
  const p = await provider();
  return p.session && accountsOf(p).length ? asEip1193(p) : null;
}

/** Starts a pairing; `onUri` receives the wc: link to show as a QR code. Resolves once the wallet approves. */
export async function connectWalletConnect(onUri: (uri: string) => void): Promise<EIP1193Provider> {
  if (!WC_PROJECT_ID) throw new Error("WalletConnect is not configured in this build.");
  const p = await provider();
  if (p.session) await p.disconnect().catch(() => undefined);
  const show = (uri: string) => onUri(uri);
  p.on("display_uri", show);
  try {
    await p.connect({
      optionalNamespaces: {
        eip155: {
          chains: [CAIP],
          methods: WALLET_METHODS,
          events: ["accountsChanged", "chainChanged"],
          rpcMap: { [robinhood.id]: robinhood.rpcUrls.default.http[0] },
        },
      },
    });
  } finally {
    p.off("display_uri", show);
  }
  if (!accountsOf(p).length) {
    await p.disconnect().catch(() => undefined);
    throw new Error(
      "The wallet connected without Robinhood Chain (4663). Add the network in the wallet (RPC https://rpc.mainnet.chain.robinhood.com), then try again.",
    );
  }
  return asEip1193(p);
}

export async function disconnectWalletConnect(): Promise<void> {
  if (up?.session) await up.disconnect().catch(() => undefined);
}

export async function qrDataUrl(uri: string): Promise<string> {
  const { toDataURL } = await import("qrcode");
  return toDataURL(uri, { margin: 1, width: 240, errorCorrectionLevel: "M" });
}
