import { useState } from "react";
import {
  bulkReview,
  fetchItem,
  MAX_BULK_ITEMS,
  reevaluateItem,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import { isHardwareSession } from "../lib/hardwareKey";
import { summarize, summaryLine } from "../lib/itemSummary";
import { DecryptError } from "../lib/quarantineCrypto";
import { bulkFailureText, describeError, errorText, type BulkFailure } from "../lib/reviewText";
import type { BulkApproveItem, BulkItemSnapshot, DecryptedQuarantineObject, QuarantineItemSummary } from "../lib/types";
import type { ImportedKey } from "./ItemDetail";
import { approveLabel, decryptItemWithKeyId, rejectLabel } from "./itemDetailLogic";

type BulkAction = "approve" | "reject" | "postpone";

const APPROVABLE_KINDS: ReadonlySet<QuarantineItemSummary["kind"]> = new Set(["retain_request", "recalled_memory", "blocked_content"]);
// The shortest credential that the review agent accepts.
const MIN_AGENT_CREDENTIAL = 32;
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

// The result of a scan of one exact selection.
interface ScanResult {
  readonly selection: string;
  readonly text: string;
  readonly failed: readonly BulkFailure[];
}

interface Props {
  readonly items: readonly QuarantineItemSummary[];
  readonly tokens: AdminSession;
  // The imported decryption key; approval and scan decrypt each item in the browser with it.
  readonly localKey?: ImportedKey | null;
  // Receives the records that a scan of the selection changed.
  readonly onReevaluated?: (records: readonly QuarantineItemSummary[]) => void;
  // failed lists items the router refused; the caller reports them.
  readonly onDone: (message: string, failed: readonly BulkFailure[]) => void;
  readonly onClear: () => void;
  readonly onUnauthorized: () => void;
}

interface HintProps {
  readonly overLimit: boolean;
  readonly scannable: boolean;
  readonly approvable: boolean;
  readonly keyLoaded: boolean;
  readonly canOpen: boolean;
  readonly hardware: boolean;
}

function BulkHint({ overLimit, scannable, approvable, keyLoaded, canOpen, hardware }: HintProps) {
  return (
    <span data-testid="bulk-hint" className="text-xs text-zinc-400">
      {overLimit && `One request takes at most ${MAX_BULK_ITEMS} items. `}
      {scannable && !keyLoaded && (approvable ? "To approve or scan a set," : "To scan a set,") + (hardware ? " give the review agent credential. " : " import the decryption key in an item or give the review agent credential. ")}
      {approvable && canOpen && "Approval decrypts each item and shows the list before it sends anything. "}
      {hardware && "One security key touch confirms the full set."}
    </span>
  );
}

// Approves, rejects, or postpones one group of items. Each action goes to the
// router as one request; a hardware-key session confirms the set with one
// touch. Approval first decrypts and digest-checks each item, then shows the
// list for the reviewer to confirm. The decryption uses the imported key in the
// browser, or the review agent when no key is imported or the item needs it.
export function BulkBar({ items, tokens, localKey = null, onDone, onClear, onUnauthorized, onReevaluated }: Props) {
  const [pending, setPending] = useState<BulkAction | null>(null);
  const [busy, setBusy] = useState(false);
  const [agentCredential, setAgentCredential] = useState("");
  const [prepared, setPrepared] = useState<Prepared | null>(null);
  const [scanState, setScanState] = useState<ScanResult | null>(null);
  const first = items[0];
  if (!first) return null;
  const rejectText = rejectLabel(false, first.kind);
  const approveText = approveLabel(false, first.kind);
  const actionText = { approve: approveText, reject: rejectText, postpone: "Postpone" } as const;
  const selection = items.map((item) => `${item.quarantine_id} ${item.updated_at}`).join("\n");
  // A list prepared for another selection is not shown and not sent.
  const current = prepared?.selection === selection ? prepared : null;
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

  // Decrypts each reviewable item. Returns null when the session ended.
  const openItems = async (): Promise<Omit<Prepared, "selection"> | null> => {
    const opened: Opened[] = [];
    const failed: BulkFailure[] = [...notReviewable];
    for (const item of reviewable) {
      try {
        const detail = await fetchItem(tokens, item.quarantine_id);
        const result = await decryptItemWithKeyId(detail, {
          useAgent: !localKey,
          agentCredential,
          tokens,
          localKey: localKey?.key ?? null,
          ...(localKey ? { localKeyId: localKey.keyId } : {}),
        });
        if (!result) throw new DecryptError("no decryption key");
        // Only the fetched record: it has a scan result only while that result is current.
        opened.push({ record: detail.record, decrypted: result.decrypted, ...(result.keyId ? { keyId: result.keyId } : {}) });
      } catch (err) {
        if (stopIfSessionEnded(err)) return null;
        failed.push(failure(item, err));
      }
    }
    return { opened, failed };
  };

  const prepareApproval = async () => {
    setBusy(true);
    const result = await openItems();
    if (!result) return;
    const { opened, failed } = result;
    setBusy(false);
    if (opened.length === 0) {
      finish("approve", failed);
      return;
    }
    setPrepared({ selection, opened, failed });
    setPending("approve");
  };

  // Scans each item with the current rules. Nothing is released.
  const scanAgain = async () => {
    setBusy(true);
    const result = await openItems();
    if (!result) return;
    const failed = [...result.failed];
    const scanned: QuarantineItemSummary[] = [];
    for (const { record, decrypted } of result.opened) {
      try {
        const response = await reevaluateItem(tokens, record.quarantine_id, decrypted);
        scanned.push({ ...record, reevaluation: response.reevaluation });
      } catch (err) {
        if (stopIfSessionEnded(err)) return;
        failed.push(failure(record, err));
      }
    }
    setBusy(false);
    onReevaluated?.(scanned);
    const passed = scanned.filter((record) => record.reevaluation?.would_pass).length;
    setScanState({ selection, text: `Scanned ${scanned.length} of ${items.length} items: ${passed} pass the current rules.`, failed });
  };

  const runBulk = async (action: BulkAction) => {
    const opened = current?.opened ?? [];
    const failed: BulkFailure[] = action === "approve" ? [...(current?.failed ?? [])] : [...notReviewable];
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

  const confirm = (action: BulkAction) => {
    setBusy(true);
    runBulk(action).catch(() => undefined);
  };

  const approvable = APPROVABLE_KINDS.has(first.kind);
  // The router can scan each kind again, but a security event holds no content.
  const scannable = first.kind !== "security_event";
  const counts = { approve: current?.opened.length ?? 0, reject: reviewable.length, postpone: reviewable.length };
  // The review agent decrypts when no key is imported; it needs its credential.
  const canOpen = localKey !== null || agentCredential.length >= MIN_AGENT_CREDENTIAL;
  const scanned = scanState?.selection === selection ? scanState : null;

  return (
    <div
      data-testid="bulk-bar"
      className="flex flex-wrap items-center gap-2 rounded-xl border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-sm"
    >
      <span className="text-sky-200">{items.length} selected</span>
      {pending === null || (pending === "approve" && !current) ? (
        <>
          {approvable && (
            <button
              type="button"
              disabled={busy || overLimit || !canOpen}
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
            disabled={busy || overLimit}
            data-testid="bulk-postpone"
            onClick={() => setPending("postpone")}
            className="rounded-lg border border-zinc-600 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
          >
            Postpone
          </button>
          {scannable && (
            <button
              type="button"
              disabled={busy || !canOpen}
              data-testid="bulk-scan"
              onClick={() => {
                scanAgain().catch(() => undefined);
              }}
              className="rounded-lg border border-zinc-600 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
            >
              Scan again
            </button>
          )}
          {scannable && (
            <input
              type="password"
              value={agentCredential}
              onChange={(event) => setAgentCredential(event.target.value)}
              placeholder={localKey ? "review agent credential (provider-wrapped items)" : "review agent credential"}
              aria-label="review agent credential"
              autoComplete="off"
              data-testid="bulk-agent-credential"
              className="w-72 rounded-lg border border-zinc-700 bg-zinc-900 px-2 py-1.5 text-xs text-zinc-200"
            />
          )}
          <BulkHint overLimit={overLimit} scannable={scannable} approvable={approvable} keyLoaded={localKey !== null} canOpen={canOpen} hardware={hardware} />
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
      {scanned && pending === null && (
        <p data-testid="bulk-scan-result" className="w-full text-xs text-zinc-200">
          {scanned.text}
          {scanned.failed.length > 0 && <span className="text-amber-300"> {bulkFailureText(scanned.failed)}</span>}
        </p>
      )}
      {pending === "approve" && current && (
        <div className="flex w-full flex-col gap-1 text-xs">
          <p className="text-zinc-400">
            These items are decrypted and each digest is correct. Examine the list, then confirm.
          </p>
          <ul data-testid="bulk-approve-list" className="flex max-h-60 list-disc flex-col gap-1 overflow-y-auto pl-4">
            {current.opened.map(({ record, decrypted }) => (
              <li key={record.quarantine_id} title={record.quarantine_id} className="break-words text-zinc-200">
                {summaryLine(summarize(record, decrypted))}
                <span className={record.reevaluation?.would_pass ? "text-emerald-300" : "text-amber-300"}>
                  {" - "}
                  {rescanNote(record)}
                </span>
              </li>
            ))}
          </ul>
          {current.failed.length > 0 && (
            <p data-testid="bulk-approve-skipped" className="text-amber-300">
              {current.failed.length} of {items.length} selected items are not in the list. The result shows the cause.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
