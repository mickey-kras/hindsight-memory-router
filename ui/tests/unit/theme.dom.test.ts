// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeSwitch } from "../../src/components/ui";
import { loadTheme, saveTheme, THEME_STORAGE_KEY } from "../../src/lib/theme";

afterEach(() => {
  cleanup();
  localStorage.clear();
  delete document.documentElement.dataset["theme"];
  vi.restoreAllMocks();
});

describe("theme", () => {
  it("is dark by default and keeps the choice of the reviewer", () => {
    expect(loadTheme()).toBe("dark");
    saveTheme("light");
    expect(document.documentElement.dataset["theme"]).toBe("light");
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("light");
    expect(loadTheme()).toBe("light");
    localStorage.setItem(THEME_STORAGE_KEY, "sepia");
    expect(loadTheme()).toBe("dark");
  });

  it("still applies to the tab when storage is off", () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("denied");
    });
    saveTheme("light");
    expect(document.documentElement.dataset["theme"]).toBe("light");
    expect(loadTheme()).toBe("dark");
  });

  it("switches with a radio group", () => {
    const onChange = vi.fn();
    render(createElement(ThemeSwitch, { theme: "dark", onChange }));
    expect(screen.getByRole("radio", { name: "Dark" }).getAttribute("aria-checked")).toBe("true");
    fireEvent.click(screen.getByRole("radio", { name: "Light" }));
    expect(onChange).toHaveBeenCalledWith("light");
  });
});
