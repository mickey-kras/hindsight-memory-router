import { useEffect, useState } from "react";
import { formatCountdown, formatTime } from "../lib/format";
import { signInWithKey, type HardwareSession } from "../lib/hardwareKey";
import { describeError } from "../lib/reviewText";

// The countdown turns amber and offers a new sign-in below this much time.
const WARN_MS = 120_000;

interface Props {
  readonly session: HardwareSession;
  // True after the router refused the session or its time ran out.
  readonly ended: boolean;
  readonly onEnded: () => void;
  readonly onSignedIn: (session: HardwareSession) => void;
}

// Remaining time of the hardware-key console session, and a new sign-in in
// place when it ends. The page state (open item, decrypted view, imported
// decryption key) stays in memory; only the session is replaced.
export function SessionBar({ session, ended, onEnded, onSignedIn }: Props) {
  const [now, setNow] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const expires = Date.parse(session.expiresAt);
  // The router gives the expiry time at sign-in only; without it there is no countdown.
  const remaining = Number.isNaN(expires) ? null : expires - now;
  const lapsed = remaining !== null && remaining <= 0;

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (lapsed && !ended) onEnded();
  }, [lapsed, ended, onEnded]);

  const signIn = async () => {
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await signInWithKey({ hardwareKeyMode: true, postponeStepUp: session.postponeStepUp }));
    } catch (err) {
      setError(describeError(err, "sign-in failed").text);
    } finally {
      setBusy(false);
    }
  };

  const button = (label: string) => (
    <button
      type="button"
      disabled={busy}
      data-testid="session-sign-in"
      onClick={() => {
        signIn().catch(() => undefined);
      }}
      className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
    >
      {busy ? "waiting for the security key..." : label}
    </button>
  );

  if (ended) {
    return (
      <div
        role="alert"
        data-testid="session-ended"
        className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-200"
      >
        <span className="min-w-0 flex-1 basis-64">
          The console session ended. Sign in again to continue. The open item and the imported decryption key stay
          in this tab.
          {error && <span className="block text-red-200">{error}</span>}
        </span>
        {button("Sign in with security key")}
      </div>
    );
  }
  if (remaining === null) return null;
  const low = remaining <= WARN_MS;
  return (
    <div data-testid="session-countdown" className="flex flex-wrap items-center justify-end gap-2 text-xs">
      {error && <span role="alert" className="text-red-300">{error}</span>}
      <span
        title={`The console session ends at ${formatTime(session.expiresAt)}. A new sign-in starts a new session.`}
        className={low ? "text-amber-300" : "text-zinc-500"}
      >
        Session ends in <span className="mono">{formatCountdown(remaining)}</span>
      </span>
      {low && button("Sign in again")}
    </div>
  );
}
