// JSON transport shared by the admin client and the hardware-key console client.

import { apiUrl } from "./config";
import type { RouterError } from "./types";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

// Sends one JSON request to the router; a non-2xx status becomes an ApiError.
export async function sendJson<T>(
  path: string,
  authorization: string | null,
  init?: RequestInit,
  hostAuth = false,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      // A cached answer or redirect can hide the current state of the router.
      cache: "no-store",
      ...init,
      ...(hostAuth ? { credentials: "same-origin" as const, mode: "same-origin" as const, redirect: "error" as const } : {}),
      headers: {
        ...(authorization === null ? {} : { Authorization: authorization }),
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        // A caller with a body that is not JSON sets its own type and headers.
        ...(init?.headers as Record<string, string> | undefined),
      },
    });
  } catch {
    throw new ApiError(0, "network_error", "router unreachable");
  }
  if (!response.ok) {
    let code = `http_${response.status}`;
    let message = `request failed with status ${response.status}`;
    try {
      const body = (await response.json()) as RouterError;
      if (typeof body.error === "string") code = body.error;
      if (typeof body.message === "string") message = body.message;
    } catch {
      // Non-JSON error body; keep the generic message.
    }
    throw new ApiError(response.status, code, message);
  }
  return (await response.json()) as T;
}
