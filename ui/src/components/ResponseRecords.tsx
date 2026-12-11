import { useState } from "react";
import { Search, TriangleAlert } from "lucide-react";
import type { QuarantineScanFinding } from "../lib/types";
import { plural } from "../lib/format";
import { type Needle } from "../lib/payloadView";
import { findingText } from "../lib/reviewText";
import { splitFlagged, type RecordMark, type ResponseRecord, type ResponseView } from "../lib/responseView";
import { Chip } from "./ui";
import { FieldList, Highlighted } from "./contentParts";

// The other records of a response open in steps, so a long list does not fill the page.
const REST_STEP = 25;
const NO_MARKS: readonly RecordMark[] = [];

function needlesOf(marks: readonly RecordMark[], query: string): Needle[] {
  const needles: Needle[] = marks.flatMap((mark) =>
    mark.terms.map((text) => ({ text, title: `${mark.finding.rule} (${mark.finding.category})`, kind: "finding" as const, word: mark.words })),
  );
  const search = query.trim();
  return search ? [...needles, { text: search, title: "search match", kind: "search" as const }] : needles;
}

function matches(entry: ResponseRecord, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (needle === "") return true;
  return [entry.title, entry.text ?? "", ...entry.fields.map((field) => `${field.label} ${field.value}`)].some((value) =>
    value.toLowerCase().includes(needle),
  );
}

// One memory, entity, graph node, graph edge or table row. Renders text only.
function RecordCard({ entry, marks, query }: Readonly<{ entry: ResponseRecord; marks: readonly RecordMark[]; query: string }>) {
  const own = marks.map((mark) => mark.finding);
  const needles = needlesOf(marks, query);
  const flagged = marks.length > 0;
  return (
    <li
      data-testid="response-record"
      data-flagged={flagged}
      className={`flex flex-col gap-2 rounded-lg border p-3 ${flagged ? "border-warn/60 bg-warn/5" : "border-line bg-card"}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h5 className="min-w-0 break-words text-sm font-medium">
          <Highlighted value={entry.title} needles={needles} />
        </h5>
        <Chip>{entry.group}</Chip>
        {own.map((finding) => (
          <Chip key={`${finding.rule}\u0000${finding.category}\u0000${finding.path ?? ""}`} tone="warn" icon={TriangleAlert} testId="record-finding">
            {findingText(finding)}
          </Chip>
        ))}
      </div>
      {entry.text !== null && (
        <p data-testid="record-text" className="whitespace-pre-wrap break-words text-sm">
          <Highlighted value={entry.text} needles={needles} />
        </p>
      )}
      {entry.fields.length > 0 && (
        <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-0.5 text-xs">
          {entry.fields.map((field) => (
            <div key={field.label} className="contents">
              <dt className="text-muted">{field.label}</dt>
              <dd className="break-words">
                <Highlighted value={field.value} needles={needles} />
              </dd>
            </div>
          ))}
        </dl>
      )}
    </li>
  );
}

interface Props {
  readonly view: ResponseView;
  readonly findings: readonly QuarantineScanFinding[];
}

// A blocked response as readable records: the flagged ones first, the rest on request.
export function ResponseRecords({ view, findings }: Props) {
  const [query, setQuery] = useState("");
  const [shown, setShown] = useState(0);
  const { flagged, rest, marks } = splitFlagged(view.records, findings);
  const searching = query.trim() !== "";
  const flaggedShown = flagged.filter((entry) => matches(entry, query));
  const restMatches = rest.filter((entry) => matches(entry, query));
  // A search reads all records. Without one, the other records open in steps.
  const restShown = searching ? restMatches.slice(0, REST_STEP * 4) : rest.slice(0, shown);
  const left = (searching ? restMatches.length : rest.length) - restShown.length;
  return (
    <div data-testid="response-records" className="flex flex-col gap-3">
      <header className="flex flex-wrap items-center gap-2">
        <h4 className="text-sm font-medium">
          {flagged.length > 0 ? `${plural(flagged.length, "flagged record")} of ${view.records.length}` : plural(view.records.length, "record")}
        </h4>
        <label className="ml-auto flex items-center gap-1.5 rounded-lg border border-line bg-page px-2 py-1 text-sm focus-within:border-brand">
          <Search aria-hidden="true" className="size-3.5 text-muted" />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            aria-label={`search in the blocked ${view.source}`}
            placeholder="Find in records"
            className="w-36 bg-transparent text-sm outline-none"
          />
        </label>
        {searching && <span className="text-xs text-muted" data-testid="record-search-count">{flaggedShown.length + restMatches.length} found</span>}
      </header>
      <FieldList fields={view.summary} />
      {flagged.length === 0 && findings.length > 0 && (
        <p className="text-sm text-muted">
          The findings name no single record. The scanner matched text that it joined from more than one field.
        </p>
      )}
      <ul data-testid="flagged-records" className="flex flex-col gap-2">
        {flaggedShown.map((entry) => (
          <RecordCard key={entry.path} entry={entry} marks={marks.get(entry.path) ?? NO_MARKS} query={query} />
        ))}
      </ul>
      {restShown.length > 0 && (
        <ul data-testid="other-records" className="flex flex-col gap-2">
          {restShown.map((entry) => (
            <RecordCard key={entry.path} entry={entry} marks={marks.get(entry.path) ?? NO_MARKS} query={query} />
          ))}
        </ul>
      )}
      {left > 0 && !searching && (
        <button
          type="button"
          data-testid="show-other-records"
          onClick={() => setShown(shown + REST_STEP)}
          className="self-start text-sm font-medium text-brand-fg hover:underline"
        >
          {shown === 0 ? `Show the other ${plural(rest.length, "record")}` : `Show ${Math.min(REST_STEP, left)} more (${left} left)`}
        </button>
      )}
      {left > 0 && searching && <p className="text-xs text-muted">{left} more matches. Make the search more specific to see them.</p>}
    </div>
  );
}
