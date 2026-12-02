// Tokens live in sessionStorage only: they survive a tab reload but die with
// the tab. Nothing is ever written to localStorage or cookies. A hardware-key
// console session is short-lived and is kept under its own key.

import type { AdminTokens } from "./api";
import { hardwareSessionLapsed, type HardwareSession } from "./hardwareKey";

const KEY = "mr-admin-tokens";
const HARDWARE_KEY = "mr-console-session";

export function loadTokens(): AdminTokens | null {
  try {
    const raw = sessionStorage.getItem(KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<AdminTokens>;
    if (typeof parsed.read !== "string") return null;
    return {
      read: parsed.read,
      review: typeof parsed.review === "string" ? parsed.review : "",
      cleanup: typeof parsed.cleanup === "string" ? parsed.cleanup : "",
    };
  } catch {
    return null;
  }
}

export function saveTokens(tokens: AdminTokens): void {
  sessionStorage.setItem(KEY, JSON.stringify(tokens));
}

export function clearTokens(): void {
  sessionStorage.removeItem(KEY);
}

export function loadHardwareSession(): HardwareSession | null {
  try {
    const raw = sessionStorage.getItem(HARDWARE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<HardwareSession>;
    if (
      parsed.kind !== "hardware" ||
      typeof parsed.token !== "string" ||
      typeof parsed.expiresAt !== "string" ||
      typeof parsed.credential !== "string" ||
      typeof parsed.postponeStepUp !== "boolean"
    ) {
      return null;
    }
    const session: HardwareSession = {
      kind: "hardware",
      token: parsed.token,
      expiresAt: parsed.expiresAt,
      credential: parsed.credential,
      postponeStepUp: parsed.postponeStepUp,
    };
    if (hardwareSessionLapsed(session)) {
      sessionStorage.removeItem(HARDWARE_KEY);
      return null;
    }
    return session;
  } catch {
    return null;
  }
}

export function saveHardwareSession(session: HardwareSession): void {
  sessionStorage.setItem(HARDWARE_KEY, JSON.stringify(session));
}

export function clearHardwareSession(): void {
  sessionStorage.removeItem(HARDWARE_KEY);
}
