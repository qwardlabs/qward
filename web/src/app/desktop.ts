// Desktop (Tauri) integration. In the browser none of this runs: isDesktop() is false.
// The desktop shell exposes exactly two commands (see desktop/src-tauri/src/lib.rs):
//   save_text: native "Save as" dialog, writes the record file locally (0600 on Unix);
//   open_url:  opens an https:// link (explorer, docs) in the system browser.

const SITE = "https://qwardlabs.com";

export const isDesktop = (): boolean => "__TAURI_INTERNALS__" in window;

async function invoke<T>(cmd: string, args: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

/** Asks where to save and writes the file. Rejects if the user cancels, so the caller keeps "Download again". */
export async function saveFileDesktop(name: string, text: string): Promise<string> {
  const path = await invoke<string | null>("save_text", { name, contents: text });
  if (!path) throw new Error("saving was cancelled");
  return path;
}

/** Links that would open a new browser tab, or a site page outside the dashboard, open in the system browser. */
export function setupDesktopLinks(): void {
  if (!isDesktop()) return;
  document.addEventListener("click", (e) => {
    const a = (e.target as Element | null)?.closest?.("a[href]") as HTMLAnchorElement | null;
    if (!a || a.hasAttribute("download")) return;
    const url = new URL(a.href, location.href);
    if (url.origin === location.origin) {
      if (url.pathname.startsWith("/app/")) return; // the dashboard itself
      // The desktop app is the dashboard only: the logo stays here, other site pages open in the browser.
      e.preventDefault();
      if (url.pathname === "/" && !url.hash) return;
      void invoke("open_url", { url: `${SITE}${url.pathname}${url.hash}` });
      return;
    }
    e.preventDefault();
    if (url.protocol === "https:") void invoke("open_url", { url: url.href });
  });
}
