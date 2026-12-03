import { useState } from "react";
import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineScanFinding } from "../lib/types";
import { formatBytes, formatTime, REASON_STYLE, STATUS_STYLE, timeAgo, writerLabel } from "../lib/format";
import { statusParts, type StatusPart } from "../lib/itemSummary";
import {
  contentCards,
  findingLocation,
  normalizedOnly,
  requestSummary,
  technicalFields,
  type Field,
} from "../lib/payloadView";
import { findingCode, findingText, reasonText } from "../lib/reviewText";
import { CopyId } from "./QueueView";

// The facts of one held item, each shown one time: the status line, why the
// router held it, the details, and a collapsed technical section.

function partClass(part: StatusPart, record: QuarantineItemSummary): string {
  if (part.tone === "reason") return `rounded px-1 ${REASON_STYLE[record.reason]}`;
  if (part.tone === "status") return `rounded px-1 ${STATUS_STYLE[record.status]}`;
  return "";
}

export function StatusLine({ record }: Readonly<{ record: QuarantineItemSummary }>) {
  return (
    <p data-testid="status-line" className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-zinc-300">
      {statusParts(record).map((part, index) => (
        <span key={part.code} className="flex items-center gap-x-1.5">
          {index > 0 && <span aria-hidden="true" className="text-zinc-600">·</span>}
          <span title={part.code} className={partClass(part, record)}>{part.text}</span>
        </span>
      ))}
    </p>
  );
}

interface WhyHeldProps {
  readonly record: QuarantineItemSummary;
  // null until the reviewer decrypts the item; scan findings are inside the encrypted object.
  readonly decrypted: DecryptedQuarantineObject | null;
}

interface FindingListProps {
  readonly testId: string;
  readonly findings: readonly QuarantineScanFinding[];
  readonly decrypted: DecryptedQuarantineObject | null;
}

function FindingList({ testId, findings, decrypted }: FindingListProps) {
  const cards = decrypted ? contentCards(decrypted.payload) : [];
  return (
    <ul data-testid={testId} className="flex list-disc flex-col gap-1 pl-4">
      {findings.map((finding) => {
        const hidden = normalizedOnly(finding, cards);
        const where = findingLocation(finding, cards);
        return (
          <li key={`${findingCode(finding)}:${finding.excerpts.join("\u0000")}`} className="text-zinc-200">
            <span title={findingCode(finding)}>{findingText(finding)}</span>
            {where.length > 0 && <span className="text-zinc-500"> in {where.join(", ")}</span>}
            {hidden.length > 0 && (
              <span className="block break-words text-zinc-400">
                Matched after normalization: <span className="mono text-zinc-200">{hidden.join(" | ")}</span>
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export function WhyHeld({ record, decrypted }: WhyHeldProps) {
  const findings = decrypted?.scan_findings;
  return (
    <div data-testid="why-held" className="flex flex-col gap-1 text-xs">
      <h3 className="font-medium text-red-300">Why it was held</h3>
      <p title={record.reason} className="text-zinc-200">{reasonText(record.reason)}</p>
      {decrypted === null && record.kind !== "security_event" && (
        <p className="text-zinc-500">Decrypt the item to see what the scan found.</p>
      )}
      {decrypted !== null && findings === undefined && (
        <p data-testid="no-findings" className="text-zinc-500">
          This item has no stored scan findings. Items quarantined before findings were stored show none.
        </p>
      )}
      {findings !== undefined && findings.length > 0 && (
        <FindingList testId="findings" findings={findings} decrypted={decrypted} />
      )}
    </div>
  );
}

interface CurrentRulesProps {
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject | null;
  // Findings of a scan in this view, with matched text. The router does not store them.
  readonly findings: readonly QuarantineScanFinding[] | null;
  // Absent when the reviewer cannot scan the item now.
  readonly onScan?: () => void;
  readonly busy: boolean;
}

// The result of a scan with the current rules, and the control that runs one.
// A scan releases nothing: the item stays held until a reviewer approves it.
export function CurrentRules({ record, decrypted, findings, onScan, busy }: CurrentRulesProps) {
  const result = record.reevaluation;
  if (!result && !onScan) return null;
  // The stored record has rule names only.
  const shown = findings ?? result?.findings.map((entry) => ({ rule: entry.matched, category: entry.reason, excerpts: [] })) ?? [];
  return (
    <div data-testid="current-rules" className="flex flex-col gap-1 text-xs">
      <h3 className="font-medium text-zinc-300">Current rules</h3>
      {result && (
        <p data-testid="reevaluation-result" className={result.would_pass ? "text-emerald-300" : "text-amber-300"}>
          {result.would_pass
            ? "This item passes the current rules. It stays held until you approve it."
            : "The current rules still hold this item."}{" "}
          <span className="text-zinc-500" title={`scanner policy ${result.scanner_policy}`}>
            Scanned <time dateTime={result.evaluated_at}>{timeAgo(result.evaluated_at)}</time>.
          </span>
        </p>
      )}
      {shown.length > 0 && <FindingList testId="reevaluation-findings" findings={shown} decrypted={decrypted} />}
      {onScan && (
        <button
          type="button"
          onClick={onScan}
          disabled={busy}
          data-testid="reevaluate"
          title="Sends the decrypted item to the router for a scan. Nothing goes to Hindsight."
          className="self-start rounded-lg border border-zinc-600 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
        >
          {busy ? "scanning..." : "Scan again with current rules"}
        </button>
      )}
    </div>
  );
}

function Rows({ fields }: Readonly<{ fields: readonly Field[] }>) {
  return (
    <>
      {fields.map((entry) => (
        <div key={entry.label} className="contents">
          <dt className="text-zinc-500">{entry.label}</dt>
          <dd className="mono min-w-0 break-words text-zinc-300">{entry.value}</dd>
        </div>
      ))}
    </>
  );
}

const DL_CLASS = "grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs";

function recordFields(record: QuarantineItemSummary): Field[] {
  const fields: Field[] = [{ label: "Writer", value: writerLabel(record) }];
  if (record.bank_id) fields.push({ label: "Bank", value: record.bank_id });
  if (record.source) fields.push({ label: "Source", value: record.source });
  if (record.source_bank) fields.push({ label: "Source bank", value: record.source_bank });
  if (record.source_memory_id) fields.push({ label: "Source memory", value: record.source_memory_id });
  return fields;
}

interface ItemDetailsProps {
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject | null;
}

// One metadata section: the stored record first, then the decrypted request
// fields that add something. A value that a record row already shows is left out.
export function ItemDetails({ record, decrypted }: ItemDetailsProps) {
  const stored = recordFields(record);
  const shown = new Set(stored.map((entry) => entry.value));
  const request = decrypted ? requestSummary(decrypted.payload, record).filter((entry) => !shown.has(entry.value)) : [];
  const times: Array<[string, string]> = [["Held", record.created_at]];
  if (record.updated_at !== record.created_at) times.push(["Updated", record.updated_at]);
  return (
    <dl data-testid="item-details" className={DL_CLASS}>
      <dt className="text-zinc-500">ID</dt>
      <dd className="min-w-0 text-zinc-300" data-testid="detail-id">
        <CopyId id={record.quarantine_id} full />
      </dd>
      <Rows fields={stored} />
      {times.map(([label, iso]) => (
        <div key={label} className="contents">
          <dt className="text-zinc-500">{label}</dt>
          <dd className="text-zinc-300">
            <time dateTime={iso}>{formatTime(iso)}</time> <span className="text-zinc-500">({timeAgo(iso)})</span>
          </dd>
        </div>
      ))}
      <Rows fields={request} />
    </dl>
  );
}

function RawJson({ decrypted }: Readonly<{ decrypted: DecryptedQuarantineObject }>) {
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");
  const raw = JSON.stringify(decrypted, null, 2);
  const copy = () => {
    navigator.clipboard
      .writeText(raw)
      .then(() => setCopied("copied"))
      .catch(() => setCopied("failed"));
  };
  return (
    <div className="mt-2">
      <div className="flex items-center gap-2">
        <span className="text-zinc-500">Raw JSON</span>
        <button
          type="button"
          onClick={copy}
          className="rounded border border-zinc-700 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-800"
        >
          {copied === "idle" ? "Copy JSON" : copied}
        </button>
      </div>
      <pre data-testid="payload" className="mono mt-1 max-h-80 overflow-auto whitespace-pre-wrap break-words text-zinc-200">
        {raw}
      </pre>
    </div>
  );
}

// Values a review rarely needs. Collapsed until the reviewer opens it.
export function TechnicalDetails({ record, decrypted }: ItemDetailsProps) {
  const fields: Field[] = [
    { label: "SHA-256", value: record.sha256 },
    { label: "Postponed", value: String(record.postpone_count) },
    { label: "Requarantined", value: String(record.requarantine_count) },
  ];
  if (record.encrypted_bytes !== undefined) {
    fields.push({ label: "Encrypted size", value: formatBytes(record.encrypted_bytes) });
  }
  if (record.expires_at) fields.push({ label: "Expires", value: record.expires_at });
  if (decrypted) fields.push(...technicalFields(decrypted.payload));
  return (
    <details data-testid="technical-details" className="text-xs">
      <summary className="cursor-pointer text-zinc-400 hover:text-zinc-200">Technical details</summary>
      <dl className={`mt-2 ${DL_CLASS}`}>
        <Rows fields={fields} />
      </dl>
      {decrypted && <RawJson decrypted={decrypted} />}
    </details>
  );
}
