import { useState } from "react";
import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineScanFinding } from "../lib/types";
import {
  contentCards,
  findingNeedles,
  highlight,
  metadataMismatches,
  normalizedOnly,
  requestSummary,
  type ContentCard,
  type Field,
  type Needle,
} from "../lib/payloadView";
import { extractOrderedPayload } from "./itemDetailLogic";
import { Banner } from "./Banner";

// Long content starts collapsed. Search and "Show all" open it.
const COLLAPSE_CHARS = 2000;
const COLLAPSE_LINES = 30;

const MARK_CLASS = {
  finding: "rounded-sm bg-red-500/30 text-red-100",
  search: "rounded-sm bg-amber-400/40 text-amber-50",
} as const;

// Renders text only: no HTML, Markdown, links, or images.
function Highlighted({ value, needles }: Readonly<{ value: string; needles: readonly Needle[] }>) {
  return (
    <>
      {highlight(value, needles).map((segment) =>
        segment.kind === null ? (
          <span key={segment.start}>{segment.text}</span>
        ) : (
          <mark key={segment.start} title={segment.mark ?? undefined} data-kind={segment.kind} className={MARK_CLASS[segment.kind]}>
            {segment.text}
          </mark>
        ),
      )}
    </>
  );
}

function FieldList({ fields, testId }: Readonly<{ fields: readonly Field[]; testId?: string }>) {
  if (fields.length === 0) return null;
  return (
    <dl data-testid={testId} className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-xs">
      {fields.map((entry) => (
        <div key={entry.label} className="contents">
          <dt className="text-zinc-500">{entry.label}</dt>
          <dd className="mono break-words text-zinc-200">{entry.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ContentCardView({ entry, findings }: Readonly<{ entry: ContentCard; findings: readonly QuarantineScanFinding[] }>) {
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState(false);
  const search: Needle[] = query.trim() ? [{ text: query.trim(), title: "search match", kind: "search" }] : [];
  const needles = [...findingNeedles(findings, entry.path), ...search];
  const matches = search.length ? highlight(entry.text, search).filter((segment) => segment.kind === "search").length : 0;
  const long = entry.text.length > COLLAPSE_CHARS || entry.text.split("\n").length > COLLAPSE_LINES;
  const open = !long || expanded || search.length > 0;

  return (
    <article data-testid="content-card" className="flex flex-col gap-2 rounded-lg border border-zinc-800 bg-zinc-900/60 p-3">
      <header className="flex flex-wrap items-center gap-2">
        <h4 className="text-xs font-medium text-zinc-200">{entry.title}</h4>
        {entry.transcript && (
          <span className="rounded border border-zinc-700 px-1.5 text-[10px] text-zinc-400">
            conversation, {entry.transcript.length} messages
          </span>
        )}
        <input
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          aria-label={`search in ${entry.title}`}
          placeholder="Search"
          className="ml-auto w-36 rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-xs outline-none focus:border-sky-500"
        />
        {search.length > 0 && <span className="text-[11px] text-zinc-400" data-testid="search-count">{matches} found</span>}
      </header>
      <FieldList fields={entry.fields} />
      <div className={open ? "" : "max-h-64 overflow-hidden"}>
        {entry.transcript ? (
          <ol data-testid="transcript" className="flex flex-col gap-2">
            {entry.transcript.map((line) => (
              <li key={line.line} className="flex flex-col gap-0.5">
                <div className="flex items-center gap-2 text-[11px]">
                  <span className="rounded bg-zinc-800 px-1.5 font-medium text-zinc-200">{line.role}</span>
                  {line.timestamp && <span className="mono text-zinc-500">{line.timestamp}</span>}
                </div>
                <p className="whitespace-pre-wrap break-words text-xs text-zinc-200">
                  <Highlighted value={line.text} needles={needles} />
                </p>
              </li>
            ))}
          </ol>
        ) : (
          <p data-testid="content-text" className="whitespace-pre-wrap break-words text-xs text-zinc-200">
            <Highlighted value={entry.text} needles={needles} />
          </p>
        )}
      </div>
      {long && search.length === 0 && (
        <button type="button" onClick={() => setExpanded(!expanded)} className="self-start text-xs text-sky-300 hover:text-sky-200">
          {expanded ? "Show less" : `Show all (${entry.text.split("\n").length} lines)`}
        </button>
      )}
    </article>
  );
}

function Findings({ findings, cards }: Readonly<{ findings: readonly QuarantineScanFinding[] | undefined; cards: readonly ContentCard[] }>) {
  if (findings === undefined) {
    return (
      <p data-testid="no-findings" className="text-xs text-zinc-500">
        This item has no stored scan findings. Items quarantined before findings were stored show none.
      </p>
    );
  }
  if (findings.length === 0) return null;
  return (
    <div data-testid="findings" className="flex flex-col gap-1">
      <h3 className="text-xs font-medium text-red-300">Why it was flagged</h3>
      <ul className="flex flex-col gap-1 text-xs">
        {findings.map((finding) => {
          const hidden = normalizedOnly(finding, cards);
          return (
            <li key={`${finding.rule}:${finding.category}:${finding.path ?? ""}:${finding.excerpts.join("\u0000")}`} className="flex flex-wrap items-baseline gap-2">
              <span className="mono rounded bg-red-500/20 px-1.5 text-red-200">{finding.rule}</span>
              <span className="text-zinc-400">{finding.category}</span>
              {finding.path && <span className="mono text-zinc-500">{finding.path}</span>}
              {hidden.length > 0 && (
                <span className="basis-full break-words text-zinc-400">
                  Matched after normalization: <span className="mono text-zinc-200">{hidden.join(" | ")}</span>
                </span>
              )}
            </li>
          );
        })}
      </ul>
    </div>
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
    <details className="text-xs">
      <summary className="cursor-pointer text-zinc-400 hover:text-zinc-200">Raw JSON</summary>
      <button
        type="button"
        onClick={copy}
        className="mt-1 rounded border border-zinc-700 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-800"
      >
        {copied === "idle" ? "Copy JSON" : copied}
      </button>
      <pre data-testid="payload" className="mono mt-1 max-h-80 overflow-auto whitespace-pre-wrap break-words text-zinc-200">
        {raw}
      </pre>
    </details>
  );
}

interface Props {
  readonly decryptedWith?: string | null;
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject;
}

export function DecryptedView({ decryptedWith = null, record, decrypted }: Props) {
  const mismatches = metadataMismatches(decrypted, record);
  const cards = contentCards(decrypted.payload);
  const orderedPayload = record.kind === "blocked_content" ? extractOrderedPayload(decrypted) : null;
  const findings = decrypted.scan_findings ?? [];
  const mismatchText = mismatches.map((entry) => `${entry.label}: ${entry.value}`).join("; ");
  return (
    <div className="flex flex-col gap-3 rounded-lg border border-emerald-500/30 bg-zinc-950 p-3">
      <div className="text-xs font-medium text-emerald-300" data-testid="decrypted-with">
        {decryptedWith ? `Decrypted with ${decryptedWith}` : "Decrypted locally"} - digest verified against the stored envelope
      </div>
      {mismatches.length > 0 && (
        <Banner
          kind="error"
          text={`Decrypted metadata differs from the stored record: ${mismatchText}`}
        />
      )}
      <Findings findings={decrypted.scan_findings} cards={cards} />
      <FieldList fields={requestSummary(decrypted.payload)} testId="request-summary" />
      {orderedPayload !== null && (
        <div>
          <h3 className="mb-1 text-xs font-medium text-emerald-300">Original field order under review</h3>
          <pre data-testid="ordered-payload" className="mono max-h-80 overflow-auto whitespace-pre-wrap break-words text-xs text-zinc-200">
            {orderedPayload}
          </pre>
        </div>
      )}
      {cards.map((entry) => (
        <ContentCardView key={entry.path} entry={entry} findings={findings} />
      ))}
      <RawJson decrypted={decrypted} />
    </div>
  );
}
