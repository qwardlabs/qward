// Marks the download card that matches the visitor's system. Nothing is sent anywhere.
export function setupDownload(): void {
  const ua = navigator.userAgent;
  const os = /Windows/i.test(ua) ? "windows" : /Mac OS X|Macintosh/i.test(ua) ? "mac" : /Linux|X11/i.test(ua) && !/Android/i.test(ua) ? "linux" : "";
  if (!os) return;
  document.querySelector(`.dl-card[data-os="${os}"]`)?.classList.add("is-here");
}
