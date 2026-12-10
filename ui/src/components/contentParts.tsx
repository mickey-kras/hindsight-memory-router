import { highlight, type Field, type Needle } from "../lib/payloadView";

// Text and field rows shared by the views of decrypted content.

const MARK_CLASS = {
  finding: "rounded-sm bg-warn/30 px-0.5 font-mono text-fg",
  search: "rounded-sm bg-brand/30 text-fg",
} as const;

export const marked = (value: string, needles: readonly Needle[]): boolean =>
  highlight(value, needles).some((segment) => segment.kind !== null);

// Renders text only: no HTML, Markdown, links, or images.
export function Highlighted({ value, needles }: Readonly<{ value: string; needles: readonly Needle[] }>) {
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

export function FieldList({ fields }: Readonly<{ fields: readonly Field[] }>) {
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
