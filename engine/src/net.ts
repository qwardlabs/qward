// Minimal fetch helpers: no dependencies, works in browsers and Node 18+.

export async function fetchJson<T>(url: string, init?: RequestInit, timeoutMs = 15_000): Promise<T> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { ...init, signal: ctrl.signal });
    if (!r.ok) throw new Error(`HTTP ${r.status} from ${new URL(url).host}`);
    return (await r.json()) as T;
  } catch (e) {
    if ((e as Error).name === "AbortError") throw new Error(`timeout from ${new URL(url).host}`);
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

interface RpcReply<T> {
  result?: T;
  error?: { code: number; message: string };
}

/** JSON-RPC 2.0 call (EVM and Solana). */
export async function rpc<T>(url: string, method: string, params: unknown[], timeoutMs?: number): Promise<T> {
  const j = await fetchJson<RpcReply<T>>(
    url,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    },
    timeoutMs
  );
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result as T;
}
