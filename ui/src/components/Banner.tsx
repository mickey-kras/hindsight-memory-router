import { CircleCheck, Info, TriangleAlert, X } from "lucide-react";

interface Props {
  readonly kind: "error" | "ok" | "info" | "warn";
  readonly text: string;
  // Tooltip, for example the raw router code behind a plain-language text.
  readonly title?: string;
  readonly onDismiss?: () => void;
}

const STYLE = {
  error: "border-danger/40 bg-danger/10",
  ok: "border-ok/40 bg-ok/10",
  info: "border-brand/40 bg-brand/10",
  warn: "border-warn/40 bg-warn/10",
} as const;

const ICON = { error: TriangleAlert, ok: CircleCheck, info: Info, warn: TriangleAlert } as const;
const ICON_TONE = { error: "text-danger-fg", ok: "text-ok-fg", info: "text-brand-fg", warn: "text-warn-fg" } as const;

export function Banner({ kind, text, title, onDismiss }: Props) {
  const className = `flex items-start gap-2 rounded-lg border px-3 py-2 text-sm text-fg ${STYLE[kind]}`;
  const Icon = ICON[kind];
  const content = (
    <>
      <Icon aria-hidden="true" className={`mt-0.5 size-4 shrink-0 ${ICON_TONE[kind]}`} />
      <span className="min-w-0 flex-1 break-words" title={title}>{text}</span>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="dismiss"
          className="shrink-0 rounded p-0.5 text-muted hover:text-fg"
        >
          <X aria-hidden="true" className="size-4" />
        </button>
      )}
    </>
  );
  if (kind === "error") {
    return (
      <div role="alert" className={className}>
        {content}
      </div>
    );
  }
  // <output> carries the implicit "status" live-region role.
  return <output className={className}>{content}</output>;
}
