import { useState } from "react";
import { ChevronRight, CircleCheck, MessageSquare, Search, Wrench } from "lucide-react";
import type { DecryptedQuarantineObject, QuarantineItemSummary, QuarantineScanFinding } from "../lib/types";
import { clockTime } from "../lib/format";
import {
  cardAnchor,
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
import { Chip, Section } from "./ui";

// Long content starts collapsed. Search and "Show all" open it.
const COLLAPSE_CHARS = 2000;
const COLLAPSE_LINES = 30;

const MARK_CLASS = {
  finding: "rounded-sm bg-warn/30 px-0.5 font-mono text-fg",
  search: "rounded-sm bg-brand/30 text-fg",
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
    <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
      {fields.map((entry) => (
        <div key={entry.label} className="contents">
          <dt className="text-muted">{entry.label}</dt>
          <dd className="break-words">{entry.value}</dd>
        </div>
      ))}
    </dl>
  );
}

const BUBBLE_CLASS = {
  user: "self-end border border-brand/40 bg-brand/12",
  other: "self-start border border-line bg-raised",
  tool: "self-start border border-line bg-page text-muted",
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
      <div className={`flex items-center gap-1.5 text-xs ${side === "user" ? "self-end" : "self-start"}`}>
        <span className="font-medium">{line.role}</span>
        {line.timestamp && (
          <time dateTime={line.timestamp} title={line.timestamp} className="text-muted">
            {clockTime(line.timestamp)}
          </time>
        )}
      </div>
      <p className={`max-w-[92%] whitespace-pre-wrap break-words rounded-lg px-3 py-2 text-sm ${BUBBLE_CLASS[side]}`}>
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
        className="inline-flex items-center gap-1 self-start rounded-full border border-line px-2.5 py-0.5 text-xs text-muted hover:bg-raised disabled:hover:bg-transparent"
      >
        <Wrench aria-hidden="true" className="size-3" />
        {label}
        <ChevronRight aria-hidden="true" className={`size-3 transition ${open ? "rotate-90" : ""}`} />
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
    <article id={cardAnchor(entry.path)} data-testid="content-card" className="flex scroll-mt-4 flex-col gap-3">
      <header className="flex flex-wrap items-center gap-2">
        {entry.title !== null && <h4 className="text-sm font-medium">{entry.title}</h4>}
        {entry.badge !== null && <Chip testId="content-badge">{entry.badge}</Chip>}
        <label className="ml-auto flex items-center gap-1.5 rounded-lg border border-line bg-page px-2 py-1 text-sm focus-within:border-brand">
          <Search aria-hidden="true" className="size-3.5 text-muted" />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            aria-label={`search in ${entry.title ?? "content"}`}
            placeholder="Find in content"
            className="w-36 bg-transparent text-sm outline-none"
          />
        </label>
        {search.length > 0 && <span className="text-xs text-muted" data-testid="search-count">{matches} found</span>}
      </header>
      <FieldList fields={entry.fields} />
      <div className={open ? "" : "max-h-64 overflow-hidden"}>
        {entry.transcript ? (
          <Transcript lines={entry.transcript} needles={needles} />
        ) : (
          <p data-testid="content-text" className="whitespace-pre-wrap break-words text-sm">
            <Highlighted value={entry.text} needles={needles} />
          </p>
        )}
      </div>
      {long && search.length === 0 && (
        <button type="button" onClick={() => setExpanded(!expanded)} className="self-start text-sm font-medium text-brand-fg hover:underline">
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
    <Section
      title="Content"
      icon={MessageSquare}
      testId="content"
      aside={
        <Chip tone="ok" icon={CircleCheck} testId="decrypted-with">
          {decryptedWith ? `Decrypted with ${decryptedWith}` : "Decrypted locally"} · digest verified
        </Chip>
      }
    >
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
          <h4 className="mb-1 text-sm font-medium">Original field order under review</h4>
          <pre data-testid="ordered-payload" className="mono max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-page p-3 text-xs">
            {orderedPayload}
          </pre>
        </div>
      )}
      {cards.map((entry) => (
        <ContentCardView key={entry.path} entry={entry} findings={findings} />
      ))}
      {cards.length === 0 && orderedPayload === null && (
        <p className="text-muted">This item has no text content. Details has the decrypted fields.</p>
      )}
    </Section>
  );
}
