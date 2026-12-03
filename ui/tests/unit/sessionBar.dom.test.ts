// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SessionBar } from "../../src/components/SessionBar";
import { HardwareKeyError, signInWithKey, type HardwareSession } from "../../src/lib/hardwareKey";

vi.mock("../../src/lib/hardwareKey", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/lib/hardwareKey")>()),
  signInWithKey: vi.fn(),
}));

const NOW = Date.parse("2026-12-03T06:00:00Z");

function session(expiresAt: string): HardwareSession {
  return { kind: "hardware", token: "mrhk_old", expiresAt, credential: "key-0", postponeStepUp: true };
}

interface Handlers {
  readonly onEnded: ReturnType<typeof vi.fn<() => void>>;
  readonly onSignedIn: ReturnType<typeof vi.fn<(next: HardwareSession) => void>>;
}

function show(expiresAt: string, ended = false): Handlers {
  const handlers: Handlers = { onEnded: vi.fn<() => void>(), onSignedIn: vi.fn<(next: HardwareSession) => void>() };
  render(createElement(SessionBar, { session: session(expiresAt), ended, ...handlers }));
  return handlers;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
  vi.setSystemTime(NOW);
  vi.mocked(signInWithKey).mockReset();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("SessionBar", () => {
  it("counts down to the expiry time from the sign-in", () => {
    const { onEnded } = show("2026-12-03T06:14:05Z");
    expect(screen.getByTestId("session-countdown").textContent).toBe("Session ends in 14:05");
    expect(screen.queryByTestId("session-sign-in")).toBeNull();
    act(() => {
      vi.advanceTimersByTime(5_000);
    });
    expect(screen.getByTestId("session-countdown").textContent).toBe("Session ends in 14:00");
    expect(onEnded).not.toHaveBeenCalled();
  });

  it("offers a new sign-in when little time is left, and reports when the time is over", () => {
    const { onEnded } = show("2026-12-03T06:01:30Z");
    expect(screen.getByTestId("session-countdown").textContent).toContain("Session ends in 1:30");
    expect(screen.getByRole("button", { name: "Sign in again" })).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(91_000);
    });
    expect(onEnded).toHaveBeenCalledTimes(1);
  });

  it("shows no countdown when the expiry time is not known", () => {
    const { onEnded } = show("");
    expect(screen.queryByTestId("session-countdown")).toBeNull();
    expect(onEnded).not.toHaveBeenCalled();
  });

  it("asks for the security key in place after the session ended", async () => {
    const next: HardwareSession = { ...session("2026-12-03T06:20:00Z"), token: "mrhk_new" };
    vi.mocked(signInWithKey)
      .mockRejectedValueOnce(new HardwareKeyError("hardware_key_cancelled", "cancelled"))
      .mockResolvedValueOnce(next);
    const { onSignedIn, onEnded } = show("2026-12-03T05:00:00Z", true);
    const prompt = screen.getByTestId("session-ended");
    expect(prompt.getAttribute("role")).toBe("alert");
    expect(prompt.textContent).toContain("The open item and the imported decryption key stay in this tab.");
    expect(onEnded).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId("session-sign-in"));
    await waitFor(() => expect(prompt.textContent).toContain("The security key prompt was cancelled or timed out."));
    expect(onSignedIn).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId("session-sign-in"));
    await waitFor(() => expect(onSignedIn).toHaveBeenCalledWith(next));
    expect(signInWithKey).toHaveBeenLastCalledWith({ hardwareKeyMode: true, postponeStepUp: true });
  });
});
