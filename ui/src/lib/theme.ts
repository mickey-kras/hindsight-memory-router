// The colour theme of the console. The choice is not sensitive, so it stays in
// localStorage and outlives the tab. Dark is the default.

export type Theme = "dark" | "light";

export const THEME_STORAGE_KEY = "mr-theme";

export function loadTheme(): Theme {
  try {
    return localStorage.getItem(THEME_STORAGE_KEY) === "light" ? "light" : "dark";
  } catch {
    // Storage can be off (privacy mode, sandboxed frame): use the default.
    return "dark";
  }
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
}

export function saveTheme(theme: Theme): void {
  applyTheme(theme);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // The theme still applies to this tab.
  }
}
