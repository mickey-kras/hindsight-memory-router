import { useEffect, useReducer, useState, type ReactNode } from "react";
import {
  ChevronRight,
  Clock,
  Ellipsis,
  Gauge,
  FileText,
  KeyRound,
  ListChecks,
  Moon,
  RefreshCw,
  Shield,
  Trash2,
  X,
  type LucideIcon,
} from "lucide-react";
import type { CapacityBucket } from "../lib/types";
import { BUCKET_NAV, BUCKETS, timeAgo } from "../lib/format";
import type { WarningLine } from "../lib/reviewText";
import type { Theme } from "../lib/theme";
import { Button, CARD, ThemeSwitch } from "./ui";

// The frame of the console: navigation, page header and the warning strip.

export type View = CapacityBucket | "intake" | "cleanup" | "access";

// A page of the navigation. Review holds the three review lists.
export type Page = "review" | "intake" | "cleanup" | "access";

export const PAGES: ReadonlyArray<{ readonly page: Page; readonly label: string; readonly icon: LucideIcon; readonly testId: string }> = [
  { page: "review", label: "Review", icon: ListChecks, testId: "nav-review" },
  { page: "intake", label: "Documents", icon: FileText, testId: "nav-intake" },
  { page: "cleanup", label: "Clean up", icon: Trash2, testId: "nav-cleanup" },
  { page: "access", label: "Access", icon: KeyRound, testId: "nav-access" },
];

export function isReviewView(view: View): view is CapacityBucket {
  return view !== "cleanup" && view !== "intake" && view !== "access";
}

export function pageOf(view: View): Page {
  return isReviewView(view) ? "review" : view;
}

// The open items of all review lists; undefined until each list has its count.
export function reviewCount(counts: Partial<Record<CapacityBucket, number>>): number | undefined {
  let sum = 0;
  for (const bucket of BUCKETS) {
    const count = counts[bucket];
    if (count === undefined) return undefined;
    sum += count;
  }
  return sum;
}

// Wide screens get the sidebar and the split view; narrow screens get the tab bar.
export const WIDE_QUERY = "(min-width: 1024px)";

export function useMediaQuery(query: string): boolean {
  const supported = typeof globalThis.matchMedia === "function";
  const [matches, setMatches] = useState(() => !supported || globalThis.matchMedia(query).matches);
  useEffect(() => {
    if (!supported) return;
    const list = globalThis.matchMedia(query);
    const update = () => setMatches(list.matches);
    update();
    list.addEventListener("change", update);
    return () => list.removeEventListener("change", update);
  }, [query, supported]);
  return matches;
}

export interface NavState {
  readonly view: View;
  readonly onView: (page: Page) => void;
  // Open items in each review list; undefined until loaded.
  readonly counts: Partial<Record<CapacityBucket, number>>;
  // Lists with a warning get an amber dot.
  readonly warned: ReadonlySet<CapacityBucket>;
}

interface ReviewTabsProps extends Omit<NavState, "onView"> {
  readonly onView: (bucket: CapacityBucket) => void;
}

function CountBadge({ value, active }: Readonly<{ value: number | undefined; active: boolean }>) {
  return (
    <span
      className={`min-w-6 rounded-full px-1.5 text-center text-xs font-semibold ${active ? "bg-brand text-white" : "bg-tag text-muted"}`}
    >
      {value ?? "…"}
    </span>
  );
}

function NavButton({ active, icon: Icon, label, testId, onClick, children }: Readonly<{
  active: boolean;
  icon: LucideIcon;
  label: string;
  testId: string;
  onClick: () => void;
  children?: ReactNode;
}>) {
  return (
    <button
      type="button"
      aria-current={active ? "page" : undefined}
      data-testid={testId}
      onClick={onClick}
      className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm transition ${
        active ? "bg-brand/12 font-medium text-brand-fg" : "text-fg/85 hover:bg-raised"
      }`}
    >
      <Icon aria-hidden="true" className="size-4 shrink-0" />
      <span className="min-w-0 flex-1 truncate text-left">{label}</span>
      {children}
    </button>
  );
}

function WarnDot({ on }: Readonly<{ on: boolean }>) {
  if (!on) return null;
  return <span title="needs attention" data-testid="warn-dot" className="size-2 shrink-0 rounded-full bg-warn" />;
}

export function Brand({ productName }: Readonly<{ productName: string }>) {
  return (
    <div className="flex items-center gap-2.5">
      <span className="bg-brand-gradient flex size-8 items-center justify-center rounded-lg text-white">
        <Shield aria-hidden="true" className="size-4.5" />
      </span>
      <div className="leading-tight">
        <h1 className="text-sm font-semibold">{productName}</h1>
        <p className="text-xs text-muted">Quarantine review</p>
      </div>
    </div>
  );
}

interface SidebarProps extends NavState {
  readonly productName: string | null;
  readonly theme: Theme;
  readonly onTheme: (theme: Theme) => void;
  readonly session: ReactNode;
}

export function Sidebar({ productName, view, onView, counts, warned, theme, onTheme, session }: SidebarProps) {
  return (
    <aside className="sticky top-0 flex h-dvh w-60 shrink-0 flex-col gap-6 border-r border-line bg-card px-3 py-4">
      {productName !== null && (
        <div className="px-2">
          <Brand productName={productName} />
        </div>
      )}
      <nav aria-label="Pages" className="flex flex-col gap-1">
        {PAGES.map(({ page, label, icon, testId }) => {
          const active = pageOf(view) === page;
          return (
            <NavButton key={page} active={active} icon={icon} label={label} testId={testId} onClick={() => onView(page)}>
              {page === "review" && (
                <>
                  <CountBadge value={reviewCount(counts)} active={active} />
                  <WarnDot on={warned.size > 0} />
                </>
              )}
            </NavButton>
          );
        })}
      </nav>
      <div className="mt-auto flex flex-col gap-3">
        <ThemeSwitch theme={theme} onChange={onTheme} />
        {session}
      </div>
    </aside>
  );
}

// The three lists of the Review page.
export function ReviewTabs({ view, onView, counts, warned }: ReviewTabsProps) {
  return (
    <div role="tablist" aria-label="Review" data-testid="stats" className="flex gap-1 overflow-x-auto border-b border-line">
      {BUCKETS.map((bucket) => {
        const active = view === bucket;
        return (
          <button
            key={bucket}
            type="button"
            role="tab"
            aria-selected={active}
            data-testid={`tab-${bucket}`}
            onClick={() => onView(bucket)}
            className={`-mb-px flex items-center gap-2 whitespace-nowrap border-b-2 px-3 py-2.5 text-sm transition ${
              active ? "border-brand font-medium text-brand-fg" : "border-transparent text-muted hover:text-fg"
            }`}
          >
            {BUCKET_NAV[bucket]}
            <CountBadge value={counts[bucket]} active={active} />
            <WarnDot on={warned.has(bucket)} />
          </button>
        );
      })}
    </div>
  );
}

interface BottomTabsProps extends NavState {
  readonly moreOpen: boolean;
  readonly onMore: () => void;
}

// The tab bar of a narrow screen. More holds the Access page, the theme and the session.
export function BottomTabs({ view, onView, counts, warned, moreOpen, onMore }: BottomTabsProps) {
  const tab = (active: boolean) =>
    `relative flex flex-1 flex-col items-center gap-0.5 py-2 text-[11px] ${active ? "font-medium text-brand-fg" : "text-muted"}`;
  const current = moreOpen || view === "access" ? "more" : pageOf(view);
  return (
    <nav aria-label="Pages" className="fixed inset-x-0 bottom-0 z-30 flex border-t border-line bg-card pb-[env(safe-area-inset-bottom)]">
      {PAGES.filter(({ page }) => page !== "access").map(({ page, label, icon: Icon, testId }) => (
        <button key={page} type="button" aria-current={current === page ? "page" : undefined} data-testid={testId} onClick={() => onView(page)} className={tab(current === page)}>
          <span className="relative">
            <Icon aria-hidden="true" className="size-5" />
            {page === "review" && (
              <span className="absolute -right-3 -top-1.5 rounded-full bg-brand px-1 text-[10px] font-semibold leading-4 text-white">{reviewCount(counts) ?? "…"}</span>
            )}
            {page === "review" && warned.size > 0 && <span className="absolute -left-1.5 -top-1 size-2 rounded-full bg-warn" />}
          </span>
          {label}
        </button>
      ))}
      <button type="button" aria-current={current === "more" ? "page" : undefined} data-testid="tab-more" onClick={onMore} className={tab(current === "more")}>
        <Ellipsis aria-hidden="true" className="size-5" />
        More
      </button>
    </nav>
  );
}

interface MoreSheetProps {
  readonly onView: (page: Page) => void;
  readonly theme: Theme;
  readonly onTheme: (theme: Theme) => void;
  readonly session: ReactNode;
  readonly onClose: () => void;
}

// The More tab: the Access page, the theme and the session.
export function MoreSheet({ onView, theme, onTheme, session, onClose }: MoreSheetProps) {
  return (
    <section data-testid="more-sheet" className="flex flex-col gap-4">
      <header className="flex items-center">
        <h2 className="text-lg font-semibold">More</h2>
        <Button tone="ghost" size="sm" icon={X} aria-label="close" onClick={onClose} className="ml-auto" />
      </header>
      <div className={`${CARD} divide-y divide-line overflow-hidden`}>
        <button type="button" data-testid="nav-access" className="flex w-full items-center gap-3 px-4 py-3.5 text-sm hover:bg-raised" onClick={() => onView("access")}>
          <KeyRound aria-hidden="true" className="size-4 text-muted" />
          Access
          <ChevronRight aria-hidden="true" className="ml-auto size-4 text-muted" />
        </button>
        <div className="flex items-center gap-3 px-4 py-3 text-sm">
          <Moon aria-hidden="true" className="size-4 text-muted" />
          Appearance
          <div className="ml-auto w-44">
            <ThemeSwitch theme={theme} onChange={onTheme} />
          </div>
        </div>
      </div>
      {session}
    </section>
  );
}

interface PageHeaderProps {
  readonly title: string;
  readonly count?: number;
  readonly subtitle: string;
  // Null hides the refresh control (chrome.header off).
  readonly refresh: { readonly updatedAt: number | null; readonly loading: boolean; readonly onRefresh: () => void } | null;
}

export function PageHeader({ title, count, subtitle, refresh }: PageHeaderProps) {
  // Re-renders the "Updated" time.
  const [, rerender] = useReducer((count: number) => count + 1, 0);
  useEffect(() => {
    const timer = setInterval(() => rerender(), 15_000);
    return () => clearInterval(timer);
  }, []);
  return (
    <header className="flex flex-wrap items-start gap-3">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <h2 className="text-xl font-semibold tracking-tight sm:text-2xl">{title}</h2>
          {count !== undefined && <span className="rounded-full bg-tag px-2 py-0.5 text-xs font-semibold text-muted">{count}</span>}
        </div>
        <p className="mt-0.5 text-sm text-muted">{subtitle}</p>
      </div>
      {refresh && (
        <div className="flex items-center gap-3">
          {refresh.updatedAt !== null && (
            <span className="hidden text-xs text-muted sm:inline">Updated {timeAgo(new Date(refresh.updatedAt).toISOString())}</span>
          )}
          <Button
            tone="secondary"
            size="md"
            icon={RefreshCw}
            aria-label="Refresh"
            title="Refresh"
            data-testid="refresh"
            disabled={refresh.loading}
            onClick={refresh.onRefresh}
            className="px-2.5"
          />
        </div>
      )}
    </header>
  );
}

// One slim strip for the warnings of a list.
export function WarningStrip({ lines }: Readonly<{ lines: readonly WarningLine[] }>) {
  if (lines.length === 0) return null;
  return (
    <output data-testid="queue-warnings" className="flex flex-col gap-1 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-sm">
      {lines.map((line) => {
        const Icon = line.kind === "limit" ? Gauge : Clock;
        return (
          <span key={line.lead} className="flex items-start gap-2">
            <Icon aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn-fg" />
            <span>
              <span className="font-medium">{line.lead}</span> <span className="text-muted">{line.text}</span>
            </span>
          </span>
        );
      })}
    </output>
  );
}


interface AuthFrameProps {
  readonly embed: boolean;
  readonly productName: string;
  readonly theme: Theme;
  readonly onTheme: (theme: Theme) => void;
  readonly testId?: string;
  readonly children: ReactNode;
}

// The frame of the sign-in screens: the brand, one card and the theme switch at the top right.
export function AuthFrame({ embed, productName, theme, onTheme, testId, children }: AuthFrameProps) {
  if (embed) {
    return (
      <div data-testid={testId} className={`${CARD} flex max-w-md flex-col gap-4 p-6`}>
        {children}
      </div>
    );
  }
  return (
    <div data-testid={testId} className="relative flex min-h-dvh flex-col items-center justify-center gap-6 px-4 py-10">
      <div className="absolute right-4 top-4 w-24">
        <ThemeSwitch theme={theme} onChange={onTheme} compact />
      </div>
      <Brand productName={productName} />
      <div className={`${CARD} flex w-full max-w-md flex-col gap-4 p-6 shadow-xl`}>{children}</div>
    </div>
  );
}
