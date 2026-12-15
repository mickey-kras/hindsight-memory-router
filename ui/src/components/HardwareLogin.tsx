import { useState } from "react";
import { ApiError } from "../lib/api";
import { HardwareKeyError, signInWithKey, type ConsoleMode, type HardwareSession } from "../lib/hardwareKey";
import { KeyRound } from "lucide-react";
import { DEFAULT_PRODUCT_NAME } from "../lib/config";
import type { Theme } from "../lib/theme";
import { Banner } from "./Banner";
import { AuthFrame } from "./Shell";
import { Button } from "./ui";

interface Props {
  readonly mode: ConsoleMode;
  readonly embed?: boolean;
  readonly notice?: string | null;
  readonly productName?: string;
  readonly theme?: Theme;
  readonly onTheme?: (theme: Theme) => void;
  readonly onSignedIn: (session: HardwareSession) => void;
  // More ways to sign in, below the security key.
  readonly children?: React.ReactNode;
}

export function HardwareLogin({ mode, embed = false, notice = null, productName = DEFAULT_PRODUCT_NAME, theme = "dark", onTheme = () => undefined, onSignedIn, children }: Props) {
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
    <AuthFrame embed={embed} productName={productName} theme={theme} onTheme={onTheme} testId="hardware-login">
      <div>
        <h2 className="text-lg font-semibold">Sign in</h2>
        <p className="mt-1 text-sm text-muted">
          This console uses hardware-key mode. Sign in with an enrolled security key: enter its PIN and touch it. Each
          review action asks for a new touch. Admin tokens do not work in this mode.
        </p>
      </div>
      {notice && <Banner kind="info" text={notice} />}
      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      <Button
        tone="primary"
        icon={KeyRound}
        disabled={busy}
        data-testid="hardware-sign-in"
        onClick={() => {
          signIn().catch(() => undefined);
        }}
        className="py-2.5"
      >
        {busy ? "Waiting for the security key..." : "Sign in with security key"}
      </Button>
      <p className="text-xs text-muted">The session stays in this tab (sessionStorage) and ends after a few minutes.</p>
      {children}
    </AuthFrame>
  );
}
