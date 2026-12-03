import { useState } from "react";
import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineScanFinding } from "../lib/types";
import { clockTime } from "../lib/format";
import {
  contentCards,
  findingNeedles,
  groupTranscript,
  highlight,
  metadataMismatches,
  onlyCreatedAtDiffers,
  type ContentCard,
  type Field,
  type Needle,
  type TranscriptLine,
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

const marked = (value: string, needles: readonly Needle[]): boolean =>
  highlight(value, needles).some((segment) => segment.kind !== null);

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

function FieldList({ fields }: Readonly<{ fields: readonly Field[] }>) {
  if (fields.length === 0) return null;
  return (
    <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-xs">
      {fields.map((entry) => (
        <div key={entry.label} className="contents">
          <dt className="text-zinc-500">{entry.label}</dt>
          <dd className="mono break-words text-zinc-200">{entry.value}</dd>
        </div>
      ))}
    </dl>
  );
}

const BUBBLE_CLASS = {
  user: "self-end bg-sky-500/15 text-sky-50",
  other: "self-start bg-zinc-800/80 text-zinc-200",
  tool: "self-start border border-zinc-800 bg-zinc-950 text-zinc-400",
} as const;

function bubbleSide(role: string): keyof typeof BUBBLE_CLASS {
  if (role === "user") return "user";
  return role === "action" ? "tool" : "other";
}

// One chat turn: user turns on the right, all other roles on the left.
function Turn({ line, needles }: Readonly<{ line: TranscriptLine; needles: readonly Needle[] }>) {
  const side = bubbleSide(line.role);
  return (
    <li data-role={line.role} className="flex flex-col gap-0.5">
      <div className={`flex items-center gap-2 text-[11px] ${side === "user" ? "self-end" : "self-start"}`}>
        <span className="font-medium text-zinc-300">{line.role}</span>
        {line.timestamp && (
          <time dateTime={line.timestamp} title={line.timestamp} className="mono text-zinc-500">
            {clockTime(line.timestamp)}
          </time>
        )}
      </div>
      <p className={`max-w-[92%] whitespace-pre-wrap break-words rounded-lg px-2.5 py-1.5 text-xs ${BUBBLE_CLASS[side]}`}>
        <Highlighted value={line.text} needles={needles} />
      </p>
    </li>
  );
}

// A run of tool calls. It starts closed unless a finding or a search match is inside it.
function ToolRun({ lines, needles }: Readonly<{ lines: readonly TranscriptLine[]; needles: readonly Needle[] }>) {
  const [expanded, setExpanded] = useState(false);
  const flagged = lines.some((line) => marked(line.text, needles));
  const open = expanded || flagged;
  const label = `${lines.length} ${lines.length === 1 ? "tool call" : "tool calls"}`;
  return (
    <li data-testid="tool-run" className="flex flex-col gap-2">
      <button
        type="button"
        aria-expanded={open}
        disabled={flagged}
        onClick={() => setExpanded(!expanded)}
        className="self-start rounded-md border border-zinc-800 px-2 py-0.5 text-[11px] text-zinc-400 hover:bg-zinc-800 disabled:hover:bg-transparent"
      >
        {open ? "▾" : "▸"} {label}
      </button>
      {open && (
        <ol className="flex flex-col gap-2">
          {lines.map((line) => (
            <Turn key={line.line} line={line} needles={needles} />
          ))}
        </ol>
      )}
    </li>
  );
}

function Transcript({ lines, needles }: Readonly<{ lines: readonly TranscriptLine[]; needles: readonly Needle[] }>) {
  return (
    <ol data-testid="transcript" className="flex flex-col gap-2">
      {groupTranscript(lines).map((group) =>
        group.kind === "turn" ? (
          <Turn key={group.line.line} line={group.line} needles={needles} />
        ) : (
          <ToolRun key={group.lines[0]?.line} lines={group.lines} needles={needles} />
        ),
      )}
    </ol>
  );
}

function ContentCardView({ entry, findings }: Readonly<{ entry: ContentCard; findings: readonly QuarantineScanFinding[] }>) {
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState(false);
  const search: Needle[] = query.trim() ? [{ text: query.trim(), title: "search match", kind: "search" }] : [];
  const needles = [...findingNeedles(findings, entry.path), ...search];
  // A conversation is searched in its messages, not in the JSON around them.
  const searched = entry.transcript ? entry.transcript.map((line) => line.text) : [entry.text];
  const matches = searched.flatMap((value) => highlight(value, search)).filter((segment) => segment.kind === "search").length;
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
          <Transcript lines={entry.transcript} needles={needles} />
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

interface Props {
  readonly decryptedWith?: string | null;
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject;
}

// The decrypted content under review. The detail panel shows the findings and the metadata around it.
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
      {onlyCreatedAtDiffers(mismatches) ? (
        <Banner
          kind="info"
          text={`The stored record and the decrypted content have different creation times (${mismatches[0]?.value}). This occurs when the router blocks a held item again. The content digest matches the stored envelope.`}
        />
      ) : (
        mismatches.length > 0 && (
          <Banner kind="error" text={`Decrypted metadata differs from the stored record: ${mismatchText}`} />
        )
      )}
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
    </div>
  );
}
