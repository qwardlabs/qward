// Light / dark theme shared by the landing page and the app. The choice is kept in localStorage;
// without a choice the system setting decides. The inline script in each page's <head> applies it
// before first paint, this module only wires the toggle buttons.

export type Theme = "light" | "dark";
const KEY = "qward-theme";

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

export function setTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* private mode: the choice lasts for this page only */
  }
  document.querySelectorAll<HTMLButtonElement>("[data-theme-toggle]").forEach((b) => {
    b.setAttribute("aria-label", t === "dark" ? "Switch to light theme" : "Switch to dark theme");
    b.setAttribute("aria-pressed", String(t === "dark"));
  });
}

export function setupThemeToggle() {
  setTheme(currentTheme());
  document.querySelectorAll<HTMLButtonElement>("[data-theme-toggle]").forEach((b) =>
    b.addEventListener("click", () => setTheme(currentTheme() === "dark" ? "light" : "dark")),
  );
}
