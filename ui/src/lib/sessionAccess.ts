// Scope and expiry checks shared by every console session kind.

import type { AdminSession, AdminTokens } from "./api";
import { isHardwareSession } from "./hardwareKey";
import { ApiError } from "./http";

// Host and hardware-key sessions carry every scope; admin tokens carry only the ones entered.
export function hasScope(session: AdminSession, scope: keyof AdminTokens): boolean {
  return session === "host" || isHardwareSession(session) || Boolean(session[scope]);
}

// True when the router ended the session: the console must sign in again.
export function sessionExpired(session: AdminSession, error: unknown): boolean {
  if (!(error instanceof ApiError) || error.status !== 401) return false;
  if (session === "host") return true;
  return isHardwareSession(session) && error.code === "hardware_key_session_required";
}
