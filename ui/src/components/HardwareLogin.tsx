import { useState } from "react";
import { ApiError } from "../lib/api";
import { HardwareKeyError, signInWithKey, type ConsoleMode, type HardwareSession } from "../lib/hardwareKey";
import { Banner } from "./Banner";

interface Props {
  readonly mode: ConsoleMode;
  readonly embed?: boolean;
  readonly notice?: string | null;
  readonly onSignedIn: (session: HardwareSession) => void;
}

// Hardware-key mode replaces the token form: an enrolled security key (PIN and
// touch) opens a short console session. Admin tokens are not accepted.
export function HardwareLogin({ mode, embed = false, notice = null, onSignedIn }: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const signIn = async () => {
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await signInWithKey(mode));
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof HardwareKeyError ? `${err.code}: ${err.message}` : "sign-in failed",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      data-testid="hardware-login"
      className={embed ? "flex max-w-md flex-col" : "mx-auto flex min-h-dvh max-w-md flex-col justify-center px-4 py-10"}
    >
      <div className="flex flex-col gap-4 rounded-2xl border border-zinc-800 bg-zinc-900/60 p-6 shadow-xl">
        {!embed && (
          <div className="flex items-center gap-2">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-emerald-400" />
            <h1 className="text-lg font-semibold tracking-tight">Memory Router</h1>
          </div>
        )}
        <p className="text-sm text-zinc-400">
          This console uses hardware-key mode. Sign in with an enrolled security key: enter its PIN and
          touch it. Each review action asks for a new touch. Admin tokens do not work in this mode.
        </p>
        {notice && <Banner kind="info" text={notice} />}
        {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
        <button
          type="button"
          disabled={busy}
          data-testid="hardware-sign-in"
          onClick={() => {
            signIn().catch(() => undefined);
          }}
          className="rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-sky-500 active:bg-sky-700 disabled:opacity-40"
        >
          {busy ? "waiting for the security key..." : "Sign in with security key"}
        </button>
        <p className="text-xs text-zinc-500">
          The session stays in this tab (sessionStorage) and ends after a few minutes.
        </p>
      </div>
    </div>
  );
}
