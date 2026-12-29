// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/components/SecurityKeysPanel", () => ({ SecurityKeysPanel: () => "keys panel" }));
vi.mock("../../src/components/AgentsPanel", () => ({ AgentsPanel: () => "agents panel" }));
vi.mock("../../src/components/ConnectorsPanel", () => ({ ConnectorsPanel: () => null }));
vi.mock("../../src/components/ExceptionsPanel", () => ({ ExceptionsPanel: () => "exceptions panel" }));
vi.mock("../../src/components/IntakeContributors", () => ({ ContributorsSection: () => "contributors panel" }));

const { AccessPanel } = await import("../../src/components/AccessPanel");
const common = { session: "host" as const, onUnauthorized: vi.fn(), onChanged: vi.fn() };
const keys = { hardwareKeyMode: true, decryptKeys: null, onKeysChanged: vi.fn() };
const parts = () => screen.getAllByRole("button").map((button) => button.dataset["testid"]);

afterEach(cleanup);

describe("AccessPanel", () => {
  it("lists the parts, opens one, and goes back", () => {
    render(createElement(AccessPanel, { ...common, keys }));
    expect(parts()).toEqual(["keys", "agents", "connectors", "exceptions", "contributors"].map((part) => `access-open-${part}`));
    for (const [part, text] of [["keys", "keys panel"], ["agents", "agents panel"], ["exceptions", "exceptions panel"], ["contributors", "contributors panel"]] as const) {
      fireEvent.click(screen.getByTestId(`access-open-${part}`));
      expect(screen.getByTestId(`access-${part}`).textContent).toContain(text);
      fireEvent.click(screen.getByTestId("access-back"));
      expect(screen.getByTestId("access")).toBeTruthy();
    }
  });

  it("shows only the contributors when the console has no key management", () => {
    render(createElement(AccessPanel, { ...common, keys: null }));
    expect(parts()).toEqual(["access-open-contributors"]);
  });
});
