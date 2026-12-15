// Sign-in of a person through the identity provider of the deployment (OIDC with PKCE).
// The router does the exchange with the provider; this page only starts the login and
// returns the code. The session token stays in the memory of the page: a reload ends it.
// Only the state and the PKCE verifier wait in sessionStorage, until the callback.

import { ApiError, sendJson } from "./http";

const PENDING_KEY = "mr-person-login";
const PROVIDER_ERROR = /^[a-z_]{1,40}$/;

export interface PersonSession {
  readonly kind: "person";
  readonly token: string;
  readonly principalId: string;
  // Milliseconds of the UNIX time when the router stops accepting the token.
  readonly expiresAt: number;
}

interface PendingLogin {
  readonly transactionId: string;
  readonly state: string;
  readonly verifier: string;
}

interface Place {
  readonly origin: string;
  readonly pathname: string;
  readonly search: string;
  readonly hash: string;
}

function base64Url(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCodePoint(byte);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function randomValue(): string {
  return base64Url(crypto.getRandomValues(new Uint8Array(32)));
}

async function challengeOf(verifier: string): Promise<string> {
  return base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

function loginError(code: string, message: string): ApiError {
  return new ApiError(0, code, message);
}

// The address that the identity provider returns to. The configuration of the router
// must list it, character for character.
export function consoleAddress(place: Pick<Place, "origin" | "pathname">): string {
  return `${place.origin}${place.pathname}`;
}

// True when the router lets a person sign in to this console. An older router, or one
// without the login of a person, answers with an error: the console then shows nothing.
export async function personLoginOn(): Promise<boolean> {
  try {
    const mode = await sendJson<{ console_login?: unknown }>("/auth/human/mode", null);
    return mode.console_login === true;
  } catch {
    return false;
  }
}

// Starts a login and returns the address of the identity provider to go to.
export async function beginPersonLogin(place: Place = globalThis.location, storage: Storage = sessionStorage): Promise<string> {
  const state = randomValue();
  const verifier = randomValue();
  const started = await sendJson<{ transaction_id: string; authorization_url: string }>("/auth/human/start", null, {
    method: "POST",
    body: JSON.stringify({ redirect_uri: consoleAddress(place), state, code_challenge: await challengeOf(verifier) }),
  });
  let target: URL;
  try {
    target = new URL(started.authorization_url);
  } catch {
    throw loginError("invalid_login", "the router gave an invalid sign-in address");
  }
  if (target.protocol !== "https:") throw loginError("invalid_login", "the router gave an invalid sign-in address");
  const pending: PendingLogin = { transactionId: started.transaction_id, state, verifier };
  storage.setItem(PENDING_KEY, JSON.stringify(pending));
  return target.toString();
}

function takePending(storage: Storage): PendingLogin | null {
  const raw = storage.getItem(PENDING_KEY);
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<PendingLogin>;
    if (typeof parsed.transactionId === "string" && typeof parsed.state === "string" && typeof parsed.verifier === "string") {
      return { transactionId: parsed.transactionId, state: parsed.state, verifier: parsed.verifier };
    }
  } catch {
    // Not a login of this page.
  }
  return null;
}

function single(params: URLSearchParams, name: string): string | null {
  const values = params.getAll(name);
  return values.length === 1 ? (values[0] ?? null) : null;
}

// Finishes a login when the page loads with the answer of the identity provider.
// Null means that this load is not such an answer.
export async function completePersonLogin(
  place: Place = globalThis.location,
  storage: Storage = sessionStorage,
  history: Pick<History, "replaceState"> = globalThis.history,
): Promise<PersonSession | null> {
  const params = new URLSearchParams(place.search);
  if (!params.has("state") && !params.has("error")) return null;
  const pending = takePending(storage);
  if (pending === null) return null;
  // One use: the pending values and the code leave the page before a request goes out.
  storage.removeItem(PENDING_KEY);
  history.replaceState(null, "", `${place.pathname}${place.hash}`);
  if (params.has("error")) {
    const reason = single(params, "error") ?? "";
    const detail = PROVIDER_ERROR.test(reason) ? ` (${reason})` : "";
    throw loginError("login_refused", `the identity provider did not complete the sign-in${detail}`);
  }
  const code = single(params, "code");
  if (code === null || single(params, "state") !== pending.state) {
    throw loginError("invalid_login", "the sign-in answer does not match this page");
  }
  const session = await sendJson<{ token: string; principal_id: string; expires_at: number }>("/auth/human/exchange", null, {
    method: "POST",
    body: JSON.stringify({ transaction_id: pending.transactionId, code, state: pending.state, code_verifier: pending.verifier }),
  });
  return { kind: "person", token: session.token, principalId: session.principal_id, expiresAt: session.expires_at * 1000 };
}

// Ends the session at the router. The page drops its token in each case.
export async function signOutPerson(session: PersonSession): Promise<void> {
  try {
    await sendJson<{ signed_out: boolean }>("/auth/human/sign-out", `Bearer ${session.token}`, { method: "POST" });
  } catch {
    // The token is gone from the page; the router ends the session at its expiry.
  }
}
