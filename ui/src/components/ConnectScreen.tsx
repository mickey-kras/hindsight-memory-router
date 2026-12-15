import { useEffect, useState } from "react";
import { fetchLiveness, type AdminTokens } from "../lib/api";
import { DEFAULT_PRODUCT_NAME } from "../lib/config";
import type { Theme } from "../lib/theme";
import { AuthFrame } from "./Shell";
import { Button } from "./ui";

interface Props {
  readonly embed?: boolean;
  readonly productName?: string;
  readonly theme?: Theme;
  readonly onTheme?: (theme: Theme) => void;
  readonly onConnect: (tokens: AdminTokens) => void;
  // More ways to sign in, below the token form.
  readonly children?: React.ReactNode;
}

export function ConnectScreen({ onConnect, children, embed = false, productName = DEFAULT_PRODUCT_NAME, theme = "dark", onTheme = () => undefined }: Props) {
  const [read, setRead] = useState("");
  const [review, setReview] = useState("");
  const [cleanup, setCleanup] = useState("");
  const [reachable, setReachable] = useState(false);
  const [probeFailed, setProbeFailed] = useState(false);

  useEffect(() => {
    fetchLiveness()
      .then(() => setReachable(true))
      .catch(() => setProbeFailed(true));
  }, []);

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!read.trim()) return;
    onConnect({ read: read.trim(), review: review.trim(), cleanup: cleanup.trim() });
  };

  let probeDot = "bg-muted";
  if (reachable) probeDot = "bg-ok";
  else if (probeFailed) probeDot = "bg-warn";

  const field = "rounded-lg border border-line bg-page px-3 py-2.5 text-sm outline-none focus:border-brand";
  return (
    <AuthFrame embed={embed} productName={productName} theme={theme} onTheme={onTheme}>
      <div>
        <h2 className="text-lg font-semibold">Connect</h2>
        <p className="mt-1 text-sm text-muted">
          Quarantine review console. Tokens stay in this tab (sessionStorage), never in localStorage or cookies.
        </p>
      </div>

      <p className="flex items-center gap-2 text-xs">
        <span className={`size-2 rounded-full ${probeDot}`} />
        {reachable && <span className="text-ok-fg">Router reachable</span>}
        {probeFailed && <span className="text-warn-fg">Router not reachable on this origin</span>}
        {!reachable && !probeFailed && <span className="text-muted">Probing router...</span>}
      </p>

      <form onSubmit={submit} className="flex flex-col gap-3">
        <label className="flex flex-col gap-1 text-sm">
          <span>
            Read token <span className="text-danger-fg">*</span>
          </span>
          <input
            type="password"
            required
            autoComplete="off"
            value={read}
            onChange={(e) => setRead(e.target.value)}
            className={field}
            placeholder="MEMORY_ROUTER_ADMIN_READ_TOKEN"
          />
        </label>
        <details className="rounded-lg border border-line px-3 py-2 text-sm" data-testid="optional-tokens">
          <summary className="cursor-pointer text-muted">Review and cleanup tokens (optional, can be added later)</summary>
          <div className="mt-3 flex flex-col gap-3">
            <label className="flex flex-col gap-1 text-sm">
              <span>Review token (approve, reject, postpone)</span>
              <input
                type="password"
                autoComplete="off"
                value={review}
                onChange={(e) => setReview(e.target.value)}
                className={field}
                placeholder="MEMORY_ROUTER_ADMIN_REVIEW_TOKEN"
              />
            </label>
            <label className="flex flex-col gap-1 text-sm">
              <span>Cleanup token</span>
              <input
                type="password"
                autoComplete="off"
                value={cleanup}
                onChange={(e) => setCleanup(e.target.value)}
                className={field}
                placeholder="MEMORY_ROUTER_ADMIN_CLEANUP_TOKEN"
              />
            </label>
          </div>
        </details>
        <Button type="submit" tone="primary" className="mt-2 py-2.5">
          Connect
        </Button>
      </form>
      <p className="text-xs text-muted">
        The quarantine decryption key is requested later, only when you open an item. It is imported as a
        non-extractable CryptoKey and never leaves the browser.
      </p>
      {children}
    </AuthFrame>
  );
}
