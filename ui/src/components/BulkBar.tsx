import { useState } from "react";
import {
  bulkReview,
  fetchItem,
  MAX_BULK_ITEMS,
  postponeItem,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import { HardwareKeyError, isHardwareSession } from "../lib/hardwareKey";
import { summarize, summaryLine } from "../lib/itemSummary";
import { DecryptError, decryptEnvelope } from "../lib/quarantineCrypto";
import { describeError, errorText, type BulkFailure } from "../lib/reviewText";
import type { BulkApproveItem, BulkItemSnapshot, DecryptedQuarantineObject, QuarantineItemSummary } from "../lib/types";
import type { ImportedKey } from "./ItemDetail";
import { approveLabel, rejectLabel } from "./itemDetailLogic";

type BulkAction = "approve" | "reject" | "postpone";

const APPROVABLE_KINDS: ReadonlyArray<QuarantineItemSummary["kind"]> = ["retain_request", "recalled_memory", "blocked_content"];
const NOT_REVIEWABLE = "This item waits for a reconcile or a finalize step. Open the item.";

// An item that the browser decrypted and digest-checked, ready for approval.
interface Opened {
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject;
  readonly keyId?: string;
}

// The approval list that the reviewer confirms, for one exact selection.
interface Prepared {
  readonly selection: string;
  readonly opened: readonly Opened[];
  readonly failed: readonly BulkFailure[];
}

function isCancelled(err: unknown): err is HardwareKeyError {
  return err instanceof HardwareKeyError && err.code === "hardware_key_cancelled";
}

function failure(item: QuarantineItemSummary, err: unknown): BulkFailure {
  const fallback = err instanceof DecryptError ? err.message : "The request failed.";
  return { id: item.quarantine_id, reason: describeError(err, fallback).text };
}

function snapshot(record: QuarantineItemSummary): BulkItemSnapshot {
  return {
    quarantine_id: record.quarantine_id,
    expected_sha256: record.sha256,
    expected_updated_at: record.updated_at,
  };
}

function rescanNote(record: QuarantineItemSummary): string {
  if (!record.reevaluation) return "not scanned again";
  return record.reevaluation.would_pass ? "passes the current rules" : "still held by the current rules";
}

interface Props {
  readonly items: readonly QuarantineItemSummary[];
  readonly tokens: AdminSession;
  // The imported decryption key; approval decrypts each item in the browser with it.
  readonly localKey?: ImportedKey | null;
  // failed lists items the router refused; the caller reports them.
  readonly onDone: (message: string, failed: readonly BulkFailure[]) => void;
  readonly onClear: () => void;
  readonly onUnauthorized: () => void;
}

// Approves, rejects, or postpones one group of items. Approve and reject go to
// the router as one request; a hardware-key session confirms the set with one
// touch. Approval first decrypts and digest-checks each item in the browser,
// then shows the list for the reviewer to confirm. Postpone has no bulk route
// and stays one request for each item.
export function BulkBar({ items, tokens, localKey = null, onDone, onClear, onUnauthorized }: Props) {
  const [pending, setPending] = useState<BulkAction | null>(null);
  const [busy, setBusy] = useState(false);
  const [preparedState, setPrepared] = useState<Prepared | null>(null);
  const first = items[0];
  if (!first) return null;
  const rejectText = rejectLabel(false, first.kind);
  const approveText = approveLabel(false, first.kind);
  const actionText = { approve: approveText, reject: rejectText, postpone: "Postpone" } as const;
  const selection = items.map((item) => `${item.quarantine_id} ${item.updated_at}`).join("\n");
  // A list prepared for another selection is not shown and not sent.
  const prepared = preparedState?.selection === selection ? preparedState : null;
  const overLimit = items.length > MAX_BULK_ITEMS;
  // The bulk routes refuse the full set when one item is in a reconcile or finalize state.
  const reviewable = items.filter((item) => item.status === "pending" || item.status === "postponed");
  const notReviewable: BulkFailure[] = items
    .filter((item) => !reviewable.includes(item))
    .map((item) => ({ id: item.quarantine_id, reason: NOT_REVIEWABLE }));
  const hardware = isHardwareSession(tokens);

  const reset = () => {
    setBusy(false);
    setPending(null);
    setPrepared(null);
  };

  // The selection stays; the reviewer signs in again and repeats the action.
  const stopIfSessionEnded = (err: unknown): boolean => {
    if (!sessionExpired(tokens, err)) return false;
    reset();
    onUnauthorized();
    return true;
  };

  const finish = (action: BulkAction, failed: readonly BulkFailure[]) => {
    reset();
    onDone(`${actionText[action].toLowerCase()}: ${items.length - failed.length} of ${items.length} items`, failed);
  };

  const prepareApproval = async () => {
    if (!localKey) return;
    setBusy(true);
    const opened: Opened[] = [];
    const failed: BulkFailure[] = [...notReviewable];
    for (const item of reviewable) {
      try {
        const detail = await fetchItem(tokens, item.quarantine_id);
        const decrypted = await decryptEnvelope(detail.encrypted, localKey.key, localKey.keyId);
        // The fetched record carries no null fields; keep the stored scan result of the list.
        const record = { ...detail.record, reevaluation: detail.record.reevaluation ?? item.reevaluation };
        opened.push({ record, decrypted, ...(detail.encrypted.version === 2 ? { keyId: localKey.keyId } : {}) });
      } catch (err) {
        if (stopIfSessionEnded(err)) return;
        failed.push(failure(item, err));
      }
    }
    setBusy(false);
    if (opened.length === 0) {
      finish("approve", failed);
      return;
    }
    setPrepared({ selection, opened, failed });
    setPending("approve");
  };

  const runBulk = async (action: "approve" | "reject") => {
    const opened = prepared?.opened ?? [];
    const failed: BulkFailure[] = action === "approve" ? [...(prepared?.failed ?? [])] : [...notReviewable];
    const entries: BulkItemSnapshot[] | BulkApproveItem[] =
      action === "approve"
        ? opened.map((entry) => ({
            ...snapshot(entry.record),
            decrypted: entry.decrypted,
            ...(entry.keyId ? { key_id: entry.keyId } : {}),
          }))
        : reviewable.map(snapshot);
    if (entries.length > 0) {
      try {
        const response = await bulkReview(tokens, action, entries);
        for (const result of response.results) {
          if (!result.ok) failed.push({ id: result.quarantine_id, reason: errorText(result.error, result.message).text });
        }
      } catch (err) {
        if (stopIfSessionEnded(err)) return;
        // The router refused the full set, or the touch was cancelled: nothing changed.
        const reason = describeError(err, "The request failed.").text;
        failed.push(...entries.map((entry) => ({ id: entry.quarantine_id, reason })));
      }
    }
    finish(action, failed);
  };

  const runPostpone = async () => {
    const failed: BulkFailure[] = [];
    for (const [index, item] of items.entries()) {
      try {
        await postponeItem(tokens, item.quarantine_id, item.sha256);
      } catch (err) {
        if (stopIfSessionEnded(err)) return;
        if (isCancelled(err)) {
          // A cancelled touch stops the batch; the rest stay unchanged.
          failed.push(...items.slice(index).map((rest) => failure(rest, err)));
          break;
        }
        failed.push(failure(item, err));
      }
    }
    finish("postpone", failed);
  };

  const confirm = (action: BulkAction) => {
    setBusy(true);
    (action === "postpone" ? runPostpone() : runBulk(action)).catch(() => undefined);
  };

  const approvable = APPROVABLE_KINDS.includes(first.kind);
  const counts = { approve: prepared?.opened.length ?? 0, reject: reviewable.length, postpone: items.length };

  return (
    <div
      data-testid="bulk-bar"
      className="flex flex-wrap items-center gap-2 rounded-xl border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-sm"
    >
      <span className="text-sky-200">{items.length} selected</span>
      {pending === null || (pending === "approve" && !prepared) ? (
        <>
          {approvable && (
            <button
              type="button"
              disabled={busy || overLimit || !localKey}
              data-testid="bulk-approve"
              onClick={() => {
                prepareApproval().catch(() => undefined);
              }}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-40"
            >
              {busy ? "decrypting..." : approveText}
            </button>
          )}
          <button
            type="button"
            disabled={busy || overLimit}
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
          <span data-testid="bulk-hint" className="text-xs text-zinc-400">
            {overLimit && `${approveText} and ${rejectText} take at most ${MAX_BULK_ITEMS} items at a time. `}
            {approvable && !localKey && "To approve a set, import the decryption key in an item first. "}
            {approvable && localKey && "Approval decrypts each item here and shows the list before it sends anything. "}
            {hardware && "One security key touch confirms the full set."}
            {hardware && tokens.postponeStepUp && " Postpone asks for a touch for each item."}
          </span>
        </>
      ) : (
        <>
          <span className="text-xs text-zinc-200">
            {actionText[pending]} {counts[pending]} {counts[pending] === 1 ? "item" : "items"}?
          </span>
          <button
            type="button"
            disabled={busy}
            data-testid="bulk-confirm"
            onClick={() => confirm(pending)}
            className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
          >
            {busy ? "working..." : "Confirm"}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={reset}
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
      {pending === "approve" && prepared && (
        <div className="flex w-full flex-col gap-1 text-xs">
          <p className="text-zinc-400">
            The browser decrypted these items and checked each digest. Examine the list, then confirm.
          </p>
          <ul data-testid="bulk-approve-list" className="flex max-h-60 list-disc flex-col gap-1 overflow-y-auto pl-4">
            {prepared.opened.map(({ record, decrypted }) => (
              <li key={record.quarantine_id} title={record.quarantine_id} className="break-words text-zinc-200">
                {summaryLine(summarize(record, decrypted))}
                <span className={record.reevaluation?.would_pass ? "text-emerald-300" : "text-amber-300"}>
                  {" - "}
                  {rescanNote(record)}
                </span>
              </li>
            ))}
          </ul>
          {prepared.failed.length > 0 && (
            <p data-testid="bulk-approve-skipped" className="text-amber-300">
              {prepared.failed.length} of {items.length} selected items are not in the list. The result shows the cause.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
