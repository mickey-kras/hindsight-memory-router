import { useEffect, useId, useLayoutEffect, useRef, type ButtonHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from "react";
import { createPortal } from "react-dom";
import { ChevronDown, Moon, Sun, type LucideIcon } from "lucide-react";
import type { Theme } from "../lib/theme";
import type { Tone } from "../lib/format";

export type { Tone } from "../lib/format";

// Shared building blocks of the console, in the Hindsight control-plane style.


const BUTTON_TONE = {
  primary: "border-transparent bg-brand text-white hover:brightness-110",
  approve: "border-transparent bg-ok text-white hover:brightness-110",
  danger: "border-danger/50 bg-transparent text-danger-fg hover:bg-danger/10",
  solidDanger: "border-transparent bg-danger text-white hover:brightness-110",
  secondary: "border-line bg-card text-fg hover:bg-raised",
  ghost: "border-transparent bg-transparent text-muted hover:bg-raised hover:text-fg",
} as const;

const BUTTON_SIZE = {
  sm: "gap-1.5 px-2.5 py-1 text-xs",
  md: "gap-2 px-3.5 py-2 text-sm",
} as const;

export type ButtonTone = keyof typeof BUTTON_TONE;

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  readonly tone?: ButtonTone;
  readonly size?: keyof typeof BUTTON_SIZE;
  readonly icon?: LucideIcon;
}

export function Button({ tone = "secondary", size = "md", icon: Icon, className = "", children, type = "button", ...rest }: ButtonProps) {
  return (
    <button
      type={type}
      className={`inline-flex items-center justify-center whitespace-nowrap rounded-lg border font-medium transition disabled:cursor-not-allowed disabled:opacity-45 ${BUTTON_TONE[tone]} ${BUTTON_SIZE[size]} ${className}`}
      {...rest}
    >
      {Icon && <Icon aria-hidden="true" className={size === "sm" ? "size-3.5" : "size-4"} />}
      {children}
    </button>
  );
}

// A dropdown with its own arrow: the arrow of the browser ignores the padding of the field.
export function Select({ className = "", children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <span className="relative inline-flex min-w-0 items-center">
      <select
        className={`w-full min-w-0 cursor-pointer appearance-none truncate rounded-lg border border-line bg-page py-1.5 pl-3 pr-9 text-sm text-fg outline-none focus-visible:border-brand disabled:cursor-not-allowed disabled:opacity-45 ${className}`}
        {...rest}
      >
        {children}
      </select>
      <ChevronDown aria-hidden="true" className="pointer-events-none absolute right-3 size-4 text-muted" />
    </span>
  );
}

const CHIP_TONE: Record<Tone, string> = {
  neutral: "border-tag-line bg-tag text-muted",
  brand: "border-brand/40 bg-brand/12 text-brand-fg",
  ok: "border-ok/40 bg-ok/12 text-ok-fg",
  danger: "border-danger/40 bg-danger/12 text-danger-fg",
  warn: "border-warn/40 bg-warn/12 text-warn-fg",
};

interface ChipProps {
  readonly tone?: Tone;
  readonly icon?: LucideIcon;
  readonly title?: string;
  readonly testId?: string;
  readonly children: ReactNode;
}

export function Chip({ tone = "neutral", icon: Icon, title, testId, children }: ChipProps) {
  return (
    <span
      title={title}
      data-testid={testId}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium ${CHIP_TONE[tone]}`}
    >
      {Icon && <Icon aria-hidden="true" className="size-3" />}
      {children}
    </span>
  );
}

export function Kbd({ children }: Readonly<{ children: ReactNode }>) {
  return <kbd className="rounded border border-line bg-raised px-1.5 font-mono text-[11px] text-muted">{children}</kbd>;
}

export const CARD = "rounded-lg border border-line bg-card";

interface SectionProps {
  readonly title: string;
  readonly icon?: LucideIcon;
  readonly aside?: ReactNode;
  readonly testId?: string;
  readonly children: ReactNode;
}

// A titled card inside a page or the detail panel.
export function Section({ title, icon: Icon, aside, testId, children }: SectionProps) {
  return (
    <section data-testid={testId} className={CARD}>
      <header className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
        {Icon && <Icon aria-hidden="true" className="size-4 text-muted" />}
        <h3 className="text-sm font-semibold">{title}</h3>
        {aside && <div className="ml-auto flex flex-wrap items-center gap-2">{aside}</div>}
      </header>
      <div className="flex flex-col gap-3 px-4 py-3 text-sm">{children}</div>
    </section>
  );
}

interface DialogProps {
  readonly title: string;
  readonly testId?: string;
  readonly onClose: () => void;
  readonly children: ReactNode;
  readonly footer: ReactNode;
}

// A modal dialog. Escape and the backdrop close it; the first control gets the
// focus when it opens. A portal keeps it above sticky and fixed bars, and the rest
// of the page is inert while it is open, so focus cannot leave it.
export function Dialog({ title, testId, onClose, children, footer }: DialogProps) {
  const root = useRef<HTMLDivElement>(null);
  const panel = useRef<HTMLDialogElement>(null);
  const close = useRef(onClose);
  useLayoutEffect(() => {
    close.current = onClose;
  });
  useEffect(() => {
    const background = [...document.body.children].filter((node) => node !== root.current && !node.hasAttribute("inert"));
    for (const node of background) node.setAttribute("inert", "");
    panel.current?.querySelector<HTMLElement>("button:not([disabled]), input, textarea")?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") close.current();
    };
    globalThis.addEventListener("keydown", onKey);
    return () => {
      globalThis.removeEventListener("keydown", onKey);
      for (const node of background) node.removeAttribute("inert");
    };
  }, []);
  return createPortal(
    <div ref={root} className="fixed inset-0 z-50 flex items-end justify-center bg-black/50 p-0 sm:items-center sm:p-4">
      <button type="button" aria-label="close dialog" tabIndex={-1} onClick={onClose} className="absolute inset-0 cursor-default" />
      <dialog
        ref={panel}
        open
        aria-modal="true"
        aria-label={title}
        data-testid={testId}
        className={`${CARD} relative m-0 flex max-h-[90dvh] w-full flex-col p-0 text-fg shadow-2xl sm:max-w-lg`}
      >
        <h2 className="border-b border-line px-5 py-4 text-base font-semibold">{title}</h2>
        <div className="flex min-h-0 flex-col gap-3 overflow-y-auto px-5 py-4 text-sm">{children}</div>
        <div className="flex flex-wrap justify-end gap-2 border-t border-line px-5 py-3">{footer}</div>
      </dialog>
    </div>,
    document.body,
  );
}

interface ThemeSwitchProps {
  readonly theme: Theme;
  readonly onChange: (theme: Theme) => void;
  readonly compact?: boolean;
}

// Dark / Light. Compact shows the icons only.
export function ThemeSwitch({ theme, onChange, compact = false }: ThemeSwitchProps) {
  // Each switch on the page is its own radio group.
  const name = useId();
  const options: Array<[Theme, string, LucideIcon]> = [
    ["dark", "Dark", Moon],
    ["light", "Light", Sun],
  ];
  return (
    <fieldset data-testid="theme-switch" className="flex rounded-lg border border-line bg-page p-0.5">
      <legend className="sr-only">Theme</legend>
      {options.map(([value, label, Icon]) => (
        <label
          key={value}
          title={label}
          className={`flex flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-brand ${
            theme === value ? "bg-card text-fg shadow-sm" : "text-muted hover:text-fg"
          }`}
        >
          <input
            type="radio"
            name={name}
            value={value}
            checked={theme === value}
            onChange={() => onChange(value)}
            aria-label={label}
            className="sr-only"
          />
          <Icon aria-hidden="true" className="size-3.5" />
          {!compact && label}
        </label>
      ))}
    </fieldset>
  );
}

interface SegmentedProps<T extends string> {
  readonly label: string;
  readonly value: T;
  readonly options: ReadonlyArray<{ readonly value: T; readonly label: string; readonly count?: number }>;
  readonly onChange: (value: T) => void;
}

// A row of mutually exclusive options, for example Pending / Postponed.
export function Segmented<T extends string>({ label, value, options, onChange }: SegmentedProps<T>) {
  return (
    <div role="tablist" aria-label={label} className="flex rounded-lg border border-line bg-card p-0.5">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          role="tab"
          aria-selected={value === option.value}
          data-testid={`status-${option.value}`}
          onClick={() => onChange(option.value)}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1 text-sm transition ${
            value === option.value ? "bg-raised font-medium text-fg shadow-sm" : "text-muted hover:text-fg"
          }`}
        >
          {option.label}
          {option.count !== undefined && <span className="text-xs text-muted">{option.count}</span>}
        </button>
      ))}
    </div>
  );
}
