import { RefreshCw } from "lucide-react";
import type { Theme } from "../lib/theme";
import { Banner } from "./Banner";
import { AuthFrame } from "./Shell";
import { Button } from "./ui";

export type ModeCheck = "checking" | "known" | "failed";

interface Props {
  readonly failed: boolean;
  readonly embed: boolean;
  readonly productName: string;
  readonly theme: Theme;
  readonly onTheme: (theme: Theme) => void;
  readonly onRetry: () => void;
}

// Shows no sign-in form, because the router did not yet tell which one applies.
export function ModeCheckScreen({ failed, embed, productName, theme, onTheme, onRetry }: Props) {
  return (
    <AuthFrame embed={embed} productName={productName} theme={theme} onTheme={onTheme} testId="mode-check">
      <h2 className="text-lg font-semibold">Sign in</h2>
      {failed ? (
        <>
          <Banner kind="error" text="The router did not answer. Check the connection, then try again." />
          <Button tone="primary" icon={RefreshCw} data-testid="mode-retry" onClick={onRetry} className="py-2.5">
            Try again
          </Button>
        </>
      ) : (
        <output className="text-sm text-muted">Checking how to sign in...</output>
      )}
    </AuthFrame>
  );
}
