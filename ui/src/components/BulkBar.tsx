import { useState } from "react";
import { ApiError, postponeItem, rejectItem, sessionExpired, type AdminSession } from "../lib/api";
import { HardwareKeyError, isHardwareSession } from "../lib/hardwareKey";
import type { QuarantineItemSummary } from "../lib/types";
import { rejectLabel } from "./itemDetailLogic";

type BulkAction = "reject" | "postpone";

function applyAction(action: BulkAction, tokens: AdminSession, item: QuarantineItemSummary): Promise<unknown> {
  return action === "reject"
    ? rejectItem(tokens, item.quarantine_id, item.sha256)
    : postponeItem(tokens, item.quarantine_id, item.sha256);
}

function isCancelled(err: unknown): err is HardwareKeyError {
  return err instanceof HardwareKeyError && err.code === "hardware_key_cancelled";
}

function failureLabel(item: QuarantineItemSummary, err: unknown): string {
  return err instanceof ApiError || err instanceof HardwareKeyError ? `${item.quarantine_id}: ${err.code}` : item.quarantine_id;
}

interface Props {
  readonly items: readonly QuarantineItemSummary[];
  readonly tokens: AdminSession;
  // failed lists items the router refused; the caller reports them.
  readonly onDone: (message: string, failed: readonly string[]) => void;
  readonly onClear: () => void;
  readonly onUnauthorized: () => void;
}

// Rejects or postpones one group of items. Approval stays per item: it needs the
// decrypted content, and approving content nobody looked at defeats the review.
// In hardware-key mode each item gets its own security key confirmation, in turn.
export function BulkBar({ items, tokens, onDone, onClear, onUnauthorized }: Props) {
  const [pending, setPending] = useState<BulkAction | null>(null);
  const [busy, setBusy] = useState(false);
  const first = items[0];
  if (!first) return null;
  const rejectText = rejectLabel(false, first.kind);

  const run = async (action: BulkAction) => {
    setBusy(true);
    const failed: string[] = [];
    for (const [index, item] of items.entries()) {
      try {
        await applyAction(action, tokens, item);
      } catch (err) {
        if (sessionExpired(tokens, err)) {
          onUnauthorized();
          return;
        }
        if (isCancelled(err)) {
          // A cancelled touch stops the batch; the rest stay unchanged.
          failed.push(...items.slice(index).map((rest) => `${rest.quarantine_id}: ${err.code}`));
          break;
        }
        failed.push(failureLabel(item, err));
      }
    }
    setBusy(false);
    setPending(null);
    const verb = action === "reject" ? rejectText.toLowerCase() : "postpone";
    onDone(`${verb}: ${items.length - failed.length} of ${items.length} items`, failed);
  };

  return (
    <div
      data-testid="bulk-bar"
      className="flex flex-wrap items-center gap-2 rounded-xl border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-sm"
    >
      <span className="text-sky-200">{items.length} selected</span>
      {pending === null ? (
        <>
          <button
            type="button"
            disabled={busy}
            data-testid="bulk-reject"
            onClick={() => setPending("reject")}
            className="rounded-lg bg-red-600/80 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-500 disabled:opacity-40"
          >
            {rejectText}
          </button>
          <button
            type="button"
            disabled={busy}
            data-testid="bulk-postpone"
            onClick={() => setPending("postpone")}
            className="rounded-lg border border-zinc-600 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
          >
            Postpone
          </button>
          <span className="text-xs text-zinc-400">
            Approval stays per item, after decrypting it.
            {isHardwareSession(tokens) && " Each item asks for its own security key touch."}
          </span>
        </>
      ) : (
        <>
          <span className="text-xs text-zinc-200">
            {pending === "reject" ? rejectText : "Postpone"} {items.length} items?
          </span>
          <button
            type="button"
            disabled={busy}
            data-testid="bulk-confirm"
            onClick={() => {
              run(pending).catch(() => undefined);
            }}
            className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
          >
            {busy ? "working..." : "Confirm"}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => setPending(null)}
            className="rounded-lg border border-zinc-600 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
        </>
      )}
      <button
        type="button"
        disabled={busy}
        onClick={onClear}
        className="ml-auto text-xs text-zinc-400 hover:text-zinc-200"
      >
        Clear selection
      </button>
    </div>
  );
}
