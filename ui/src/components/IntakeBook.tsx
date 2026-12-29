import { bookState, bookStatusText, coverIndex, savedPercent } from "../lib/intake";
import type { IntakeDocument } from "../lib/types";

// One document in the grid of the Documents page. A title and an author are untrusted:
// React renders them as plain text only.

// White text has a contrast of 6:1 or more on each colour.
const COVERS = ["bg-[#1d4e89]", "bg-[#6b2d5c]", "bg-[#1a5c4c]", "bg-[#7f4419]", "bg-[#444b6e]", "bg-[#7a2e39]"];

export function Cover({ document, small = false }: Readonly<{ document: IntakeDocument; small?: boolean }>) {
  const colour = COVERS[coverIndex(document.document_id, COVERS.length)] ?? "";
  return (
    <span
      aria-hidden="true"
      className={`flex aspect-3/4 flex-col justify-between overflow-hidden rounded-lg border border-line text-white ${colour} ${small ? "p-2" : "px-3 py-3.5"}`}
    >
      <span className={`font-semibold leading-tight wrap-anywhere ${small ? "line-clamp-5 text-[10px]" : "line-clamp-6 pr-6 text-[15px]"}`}>{document.title}</span>
      {!small && <span className="line-clamp-2 text-xs text-white/85">{document.author}</span>}
    </span>
  );
}

function statusColour(document: IntakeDocument): string {
  const state = bookState(document);
  if (state === "problem" || (state === "review" && document.findings.length > 0)) return "text-warn-fg";
  return state === "ready" ? "text-ok-fg" : "text-muted";
}

export function ProgressBar({ percent }: Readonly<{ percent: number }>) {
  return <progress aria-label="Saved" max={100} value={percent} className="mt-1.5 block h-1 w-full appearance-none overflow-hidden rounded-full bg-line [&::-moz-progress-bar]:bg-brand [&::-webkit-progress-bar]:bg-line [&::-webkit-progress-value]:bg-brand" />;
}

interface Props {
  readonly document: IntakeDocument;
  readonly open: boolean;
  readonly selected: boolean;
  // Null without the review authority.
  readonly onSelect: ((selected: boolean) => void) | null;
  readonly onOpen: () => void;
}

export function Book({ document, open, selected, onSelect, onOpen }: Props) {
  const percent = bookState(document) === "working" ? savedPercent(document) : null;
  return (
    <li data-testid={`intake-row-${document.document_id}`} className="relative min-w-0">
      <button
        type="button"
        aria-label={`Open ${document.title}`}
        aria-current={open ? "true" : undefined}
        onClick={onOpen}
        className="block w-full rounded-lg text-left transition hover:brightness-110"
      >
        <span className={`block rounded-lg ${open || selected ? "outline-2 outline-offset-2 outline-brand-fg" : ""}`}>
          <Cover document={document} />
        </span>
        <span className="mt-2 line-clamp-2 font-semibold leading-snug wrap-anywhere">{document.title}</span>
        {document.author && <span className="block truncate text-xs text-muted">{document.author}</span>}
        <span data-testid={`intake-status-${document.document_id}`} className={`block text-xs ${statusColour(document)}`}>
          {bookStatusText(document)}
        </span>
        {percent !== null && <ProgressBar percent={percent} />}
      </button>
      {onSelect && (
        <label className="absolute right-0 top-0 flex size-10 cursor-pointer items-center justify-center">
          <input
            type="checkbox"
            checked={selected}
            aria-label={`Select ${document.title}`}
            onChange={(event) => onSelect(event.target.checked)}
            className="size-5"
          />
        </label>
      )}
    </li>
  );
}
