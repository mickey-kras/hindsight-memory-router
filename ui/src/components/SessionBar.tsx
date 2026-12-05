import { useEffect, useState } from "react";
import { KeyRound } from "lucide-react";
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
  // Narrow screens show the countdown on the page only when little time is left.
  readonly onlyWhenLow?: boolean;
}

// Remaining time of the hardware-key console session, and a new sign-in in
// place when it ends. The page state (open item, decrypted view, imported
// decryption key) stays in memory; only the session is replaced.
export function SessionBar({ session, ended, onEnded, onSignedIn, onlyWhenLow = false }: Props) {
  const [now, setNow] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const expires = Date.parse(session.expiresAt);
  // Without an end time from the router there is no countdown.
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
      className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:brightness-110 disabled:opacity-45"
    >
      <KeyRound aria-hidden="true" className="size-3.5" />
      {busy ? "Waiting for the security key..." : label}
    </button>
  );

  if (ended) {
    return (
      <div
        role="alert"
        data-testid="session-ended"
        className="flex flex-wrap items-center gap-3 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-sm"
      >
        <span className="min-w-0 flex-1 basis-64">
          The console session ended. Sign in again to continue. The open item and the imported decryption key stay
          in this tab.
          {error && <span className="block text-danger-fg">{error}</span>}
        </span>
        {button("Sign in with security key")}
      </div>
    );
  }
  if (remaining === null) return null;
  const low = remaining <= WARN_MS;
  if (onlyWhenLow && !low) return null;
  return (
    <div className="flex flex-col gap-2 text-xs">
      <div
        data-testid="session-countdown"
        title={`The console session ends at ${formatTime(session.expiresAt)}. A confirmed action starts the time again.`}
        className={`flex items-center justify-between ${low ? "text-warn-fg" : "text-muted"}`}
      >
        <span>Session ends in </span>
        <span className="font-mono">{formatCountdown(remaining)}</span>
      </div>
      {error && <span role="alert" className="text-danger-fg">{error}</span>}
      {low && button("Sign in again")}
    </div>
  );
}
