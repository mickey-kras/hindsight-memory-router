import { useState } from "react";
import { ChevronRight, CircleCheck, CircleHelp, Clock, Repeat, ScanSearch, ShieldAlert, ShieldOff, TriangleAlert } from "lucide-react";
import { WAIVABLE_CATEGORIES } from "../lib/hardwareKey";
import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineScanFinding } from "../lib/types";
import { formatBytes, formatTime, REASON_LABEL, REASON_TONE, sentence, STATUS_LABEL, STATUS_TONE, timeAgo, writerLabel } from "../lib/format";
import { expiresInDays, repeatText } from "../lib/itemSummary";
import {
  cardAnchor,
  contentCards,
  distinctFindings,
  findingCards,
  normalizedOnly,
  requestSummary,
  technicalFields,
  withoutContent,
  type ContentCard,
  type Field,
} from "../lib/payloadView";
import { findingCode, findingText, reasonText } from "../lib/reviewText";
import { CopyId } from "./QueueView";
import { Button, Chip, Section } from "./ui";

// The facts of one held item, each shown one time: the status chips, why the
// router held it, and the collapsed details.

export function StatusChips({ record, expiryWindowDays }: Readonly<{ record: QuarantineItemSummary; expiryWindowDays: number }>) {
  const days = expiresInDays(record, expiryWindowDays);
  const repeat = repeatText(record);
  return (
    <p data-testid="status-line" className="flex flex-wrap items-center gap-1.5">
      <Chip tone={REASON_TONE[record.reason]} title={record.reason}>{sentence(REASON_LABEL[record.reason])}</Chip>
      <Chip tone={STATUS_TONE[record.status]} title={record.status}>{sentence(STATUS_LABEL[record.status])}</Chip>
      {repeat && <Chip icon={Repeat}>{repeat}</Chip>}
      {days !== null && record.expires_at && (
        <Chip tone="warn" icon={Clock} title={`expires ${formatTime(record.expires_at)}`}>
          {days === 0 ? "Expires today" : `Expires in ${days}d`}
        </Chip>
      )}
    </p>
  );
}

function jumpTo(entry: ContentCard) {
  document.getElementById(cardAnchor(entry.path))?.scrollIntoView({ block: "start", behavior: "smooth" });
}

interface FindingListProps {
  readonly testId: string;
  readonly findings: readonly QuarantineScanFinding[];
  readonly decrypted: DecryptedQuarantineObject | null;
  // Opens the form for a scoped exception of one excerpt; absent when the item takes none.
  readonly onAllow?: (finding: QuarantineScanFinding, excerpt: string) => void;
}

function FindingList({ testId, findings, decrypted, onAllow }: FindingListProps) {
  const cards = decrypted ? contentCards(decrypted.payload) : [];
  return (
    <ul data-testid={testId} className="flex flex-col gap-1.5">
      {distinctFindings(findings).map((finding) => {
        const hidden = normalizedOnly(finding, cards);
        const where = findingCards(finding, cards);
        return (
          <li key={`${findingCode(finding)}:${finding.excerpts.join("\u0000")}`} className="flex items-start gap-2">
            <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn-fg" />
            <span className="min-w-0">
              <span title={findingCode(finding)}>{findingText(finding)}</span>
              {where.length > 0 && (
                <span className="text-muted">
                  {" in "}
                  {where.map((entry, index) => (
                    <span key={entry.path}>
                      {index > 0 && ", "}
                      <button type="button" onClick={() => jumpTo(entry)} className="text-brand-fg underline underline-offset-2 hover:no-underline">
                        {entry.title}
                      </button>
                    </span>
                  ))}
                </span>
              )}
              {hidden.length > 0 && (
                <span className="block break-words text-muted">
                  Matched after normalization: <span className="mono text-fg">{hidden.join(" | ")}</span>
                </span>
              )}
              {onAllow && WAIVABLE_CATEGORIES.has(finding.category) && (
                <span className="mt-1 flex flex-wrap gap-1.5">
                  {finding.excerpts.map((excerpt) => (
                    <Button
                      key={excerpt}
                      size="sm"
                      icon={ShieldOff}
                      onClick={() => onAllow(finding, excerpt)}
                      data-testid="allow-excerpt"
                      title="Create a scoped exception for this excerpt"
                    >
                      Allow <span className="mono">{excerpt}</span>
                    </Button>
                  ))}
                </span>
              )}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

interface WhyHeldProps {
  readonly record: QuarantineItemSummary;
  // null until the reviewer decrypts the item; scan findings are inside the encrypted object.
  readonly decrypted: DecryptedQuarantineObject | null;
  // Findings of a scan in this view, with matched text. The router does not store them.
  readonly rescanFindings: readonly QuarantineScanFinding[] | null;
  // Absent when the reviewer cannot scan the item now.
  readonly onScan?: () => void;
  readonly scanning: boolean;
  // What this kind of item is and what the actions do.
  readonly help: string;
  // A security event that names a separate item with the blocked content.
  readonly onOpenBlocked?: () => void;
  // Opens the form for a scoped exception of one stored finding excerpt.
  readonly onAllow?: (finding: QuarantineScanFinding, excerpt: string) => void;
}

// The reason, the findings, and the result of a scan with the current rules.
// A scan releases nothing: the item stays held until a reviewer approves it.
export function WhyHeld({ record, decrypted, rescanFindings, onScan, scanning, help, onOpenBlocked, onAllow }: WhyHeldProps) {
  const [showHelp, setShowHelp] = useState(false);
  const findings = decrypted?.scan_findings;
  const result = record.reevaluation;
  // The stored record has rule names only.
  const rescanned = rescanFindings ?? result?.findings.map((entry) => ({ rule: entry.matched, category: entry.reason, excerpts: [] })) ?? [];
  return (
    <Section
      title="Why it was held"
      testId="why-held"
      aside={
        <button
          type="button"
          aria-label="what this item is"
          aria-expanded={showHelp}
          onClick={() => setShowHelp(!showHelp)}
          className="rounded-full p-0.5 text-muted hover:text-fg"
        >
          <CircleHelp aria-hidden="true" className="size-4" />
        </button>
      }
    >
      {showHelp && (
        <p data-testid="kind-explanation" className="rounded-lg border border-line bg-raised px-3 py-2 text-xs text-muted">
          {help}
        </p>
      )}
      <p title={record.reason}>{reasonText(record.reason)}</p>
      {decrypted === null && record.kind !== "security_event" && (
        <p className="text-muted">Decrypt the item to see what the scan found.</p>
      )}
      {decrypted !== null && findings === undefined && (
        <p data-testid="no-findings" className="text-muted">
          This item has no stored scan findings. Items quarantined before findings were stored show none.
        </p>
      )}
      {findings !== undefined && findings.length > 0 && <FindingList testId="findings" findings={findings} decrypted={decrypted} onAllow={onAllow} />}
      {onOpenBlocked && (
        <p data-testid="blocked-content-link" className="flex flex-wrap items-center gap-2 text-muted">
          <ShieldAlert aria-hidden="true" className="size-4" />
          A separate item holds the content that the router blocked.
          <Button tone="secondary" size="sm" onClick={onOpenBlocked} data-testid="blocked-content-open">
            Open the blocked content
          </Button>
        </p>
      )}
      {(result || onScan) && (
        <div data-testid="current-rules" className="flex flex-col gap-2 border-t border-line pt-3">
          <div className="flex flex-wrap items-center gap-2">
            {result ? (
              <p data-testid="reevaluation-result" className="flex min-w-0 flex-1 items-center gap-2">
                {result.would_pass ? (
                  <CircleCheck aria-hidden="true" className="size-4 shrink-0 text-ok-fg" />
                ) : (
                  <TriangleAlert aria-hidden="true" className="size-4 shrink-0 text-warn-fg" />
                )}
                <span>
                  {result.would_pass
                    ? "This item passes the current rules. It stays held until you approve it."
                    : "The current rules still hold this item."}{" "}
                  <span className="text-muted" title={`scanner policy ${result.scanner_policy}`}>
                    Scanned <time dateTime={result.evaluated_at}>{timeAgo(result.evaluated_at)}</time>.
                  </span>
                </span>
              </p>
            ) : (
              <p className="min-w-0 flex-1 text-muted">Not scanned with the current rules yet.</p>
            )}
            {onScan && (
              <Button
                tone="secondary"
                size="sm"
                icon={ScanSearch}
                onClick={onScan}
                disabled={scanning}
                data-testid="reevaluate"
                title="Sends the decrypted item to the router for a scan. Nothing goes to Hindsight."
              >
                {scanning ? "Scanning..." : "Scan again"}
              </Button>
            )}
          </div>
          {rescanned.length > 0 && <FindingList testId="reevaluation-findings" findings={rescanned} decrypted={decrypted} />}
        </div>
      )}
    </Section>
  );
}

function Rows({ fields, mono = false }: Readonly<{ fields: readonly Field[]; mono?: boolean }>) {
  return (
    <>
      {fields.map((entry) => (
        <div key={entry.label} className="contents">
          <dt className="text-muted">{entry.label}</dt>
          <dd className={`min-w-0 break-words ${mono ? "mono text-xs" : ""}`}>{entry.value}</dd>
        </div>
      ))}
    </>
  );
}

const DL_CLASS = "grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm";

function recordFields(record: QuarantineItemSummary): Field[] {
  const fields: Field[] = [
    { label: "Writer", value: writerLabel(record) },
    { label: "Reason code", value: record.reason },
    { label: "Kind", value: record.kind },
  ];
  if (record.bank_id) fields.push({ label: "Bank", value: record.bank_id });
  if (record.source) fields.push({ label: "Source", value: record.source });
  if (record.source_bank) fields.push({ label: "Source bank", value: record.source_bank });
  return fields;
}

interface DetailsProps {
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject | null;
}

function RawJson({ value, testId }: Readonly<{ value: unknown; testId: string }>) {
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");
  const raw = JSON.stringify(value, null, 2);
  const copy = () => {
    navigator.clipboard
      .writeText(raw)
      .then(() => setCopied("copied"))
      .catch(() => setCopied("failed"));
  };
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-2">
        <span className="text-muted">Raw JSON</span>
        <Button tone="secondary" size="sm" onClick={copy}>
          {copied === "idle" ? "Copy JSON" : copied}
        </Button>
      </div>
      <pre data-testid={testId} className="mono max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-page p-3 text-xs">
        {raw}
      </pre>
    </div>
  );
}

// IDs, hashes, counters, expiry, metadata and the raw JSON. Collapsed until the reviewer opens it.
export function Details({ record, decrypted }: DetailsProps) {
  const stored = recordFields(record);
  const shown = new Set(stored.map((entry) => entry.value));
  const request = decrypted ? requestSummary(decrypted.payload, record).filter((entry) => !shown.has(entry.value)) : [];
  const times: Array<[string, string]> = [["Held", record.created_at]];
  if (record.updated_at !== record.created_at) times.push(["Updated", record.updated_at]);
  if (record.expires_at) times.push(["Expires", record.expires_at]);
  const counters: Field[] = [
    { label: "Postponed", value: String(record.postpone_count) },
    { label: record.kind === "security_event" ? "Repeats" : "Held again", value: String(record.requarantine_count) },
  ];
  if (record.encrypted_bytes !== undefined) counters.push({ label: "Encrypted size", value: formatBytes(record.encrypted_bytes) });
  const seen = (record.occurrences ?? []).length > 1 ? [...(record.occurrences ?? [])].reverse() : [];
  const hashes: Field[] = [{ label: "SHA-256", value: record.sha256 }];
  if (record.source_memory_id) hashes.push({ label: "Source memory", value: record.source_memory_id });
  if (record.source_content_sha256) hashes.push({ label: "Source content SHA-256", value: record.source_content_sha256 });
  return (
    <details data-testid="technical-details" className="group rounded-lg border border-line bg-card">
      <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-sm">
        <ChevronRight aria-hidden="true" className="size-4 text-muted transition group-open:rotate-90" />
        <span className="font-semibold">Details</span>
        <span className="text-muted">IDs, hashes, counters, raw JSON</span>
      </summary>
      <div className="flex flex-col gap-4 border-t border-line px-4 py-3">
        <dl data-testid="item-details" className={DL_CLASS}>
          <dt className="text-muted">ID</dt>
          <dd className="min-w-0" data-testid="detail-id">
            <CopyId id={record.quarantine_id} full />
          </dd>
          <Rows fields={stored} />
          {times.map(([label, iso]) => (
            <div key={label} className="contents">
              <dt className="text-muted">{label}</dt>
              <dd>
                <time dateTime={iso}>{formatTime(iso)}</time> <span className="text-muted">({timeAgo(iso)})</span>
              </dd>
            </div>
          ))}
          <Rows fields={counters} />
          {seen.length > 0 && (
            <div className="contents" data-testid="occurrences">
              <dt className="text-muted">Seen at</dt>
              <dd>
                <ul className="flex flex-col">
                  {seen.map((iso) => (
                    <li key={iso}>
                      <time dateTime={iso}>{formatTime(iso)}</time> <span className="text-muted">({timeAgo(iso)})</span>
                    </li>
                  ))}
                </ul>
                {record.requarantine_count + 1 > seen.length && <span className="text-muted">The router keeps the latest {seen.length} times.</span>}
              </dd>
            </div>
          )}
          <Rows fields={hashes} mono />
          <Rows fields={request} />
          {decrypted && <Rows fields={technicalFields(decrypted.payload)} />}
        </dl>
        {/* "payload" is the decrypted object; before decryption only the stored record is known. */}
        {decrypted ? <RawJson value={withoutContent(decrypted)} testId="payload" /> : <RawJson value={record} testId="record-json" />}
      </div>
    </details>
  );
}
