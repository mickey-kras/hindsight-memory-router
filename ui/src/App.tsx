import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  fetchStats,
  hasScope,
  listQueue,
  sessionExpired,
  type AdminTokens,
  type AdminSession,
} from "./lib/api";
import {
  clearHardwareSession,
  clearTokens,
  loadHardwareSession,
  loadTokens,
  saveHardwareSession,
  saveTokens,
} from "./lib/session";
import {
  isHardwareSession,
  probeConsoleMode,
  signOut,
  type ConsoleMode,
  type HardwareSession,
} from "./lib/hardwareKey";
import { ConfigError, resolveUiConfig, THEME_VARS, type ResolvedUiConfig, type UiTheme } from "./lib/config";
import type { CapacityBucket, QuarantineItemSummary, QuarantineStats } from "./lib/types";
import { BUCKETS } from "./lib/format";
import { ConnectScreen } from "./components/ConnectScreen";
import { StatsBar } from "./components/StatsBar";
import { QueueView } from "./components/QueueView";
import { ItemDetail, type ImportedKey } from "./components/ItemDetail";
import { CleanupPanel } from "./components/CleanupPanel";
import { Banner } from "./components/Banner";
import { BulkBar } from "./components/BulkBar";
import { HardwareLogin } from "./components/HardwareLogin";
import { SecurityKeysPanel } from "./components/SecurityKeysPanel";

const QUEUE_PAGE_SIZE = 100;
const EMPTY_TEXT: Record<CapacityBucket, string> = {
  write: "No blocked writes to review.",
  read: "No blocked reads to review.",
  security: "No security events to review.",
};
const HOST_UNAUTHORIZED = "401 unauthorized - sign in through the host, then refresh";
const HARDWARE_SESSION_ENDED = "The console session ended. Sign in again with your security key.";

function initialSession(config: ResolvedUiConfig | null): AdminSession | null {
  if (config === null) return null;
  if (config.auth === "host") return "host";
  return loadHardwareSession() ?? loadTokens();
}

function isUnauthorized(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

// Host and hardware-key sessions end on the router side; their late results are dropped.
function isManagedSession(session: AdminSession): boolean {
  return session === "host" || isHardwareSession(session);
}

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof ApiError ? `${err.code}: ${err.message}` : fallback;
}

function refreshErrorMessage(err: unknown, session: AdminSession): string {
  if (isUnauthorized(err)) {
    if (session === "host") return HOST_UNAUTHORIZED;
    if (isHardwareSession(session)) return HARDWARE_SESSION_ENDED;
    return "401 unauthorized - check the read token and its scope";
  }
  return errorMessage(err, "refresh failed");
}

// A host or hardware-key session that expired while a request was in flight must not apply its result.
function isStaleHostResult(session: AdminSession, epoch: number, current: number): boolean {
  return isManagedSession(session) && epoch !== current;
}

function footerText(session: AdminSession): string {
  if (session === "host") return "Authentication is managed by the host.";
  if (isHardwareSession(session)) return "Security key session in sessionStorage only; each action asks for a touch.";
  return "Tokens in sessionStorage only.";
}

export default function App() {
  const [host] = useState<{ config: ResolvedUiConfig | null; error: string | null }>(() => {
    try {
      return { config: resolveUiConfig(), error: null };
    } catch (err) {
      return {
        config: null,
        error: err instanceof ConfigError ? err.message : "invalid host configuration",
      };
    }
  });
  const [tokens, setTokens] = useState<AdminSession | null>(() => initialSession(host.config));
  const [stats, setStats] = useState<QuarantineStats | null>(null);
  const [items, setItems] = useState<QuarantineItemSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<QuarantineItemSummary | null>(null);
  const [bucket, setBucket] = useState<CapacityBucket>("write");
  const [counts, setCounts] = useState<Partial<Record<CapacityBucket, number>>>({});
  const [bulkSelected, setBulkSelected] = useState<ReadonlySet<string>>(new Set());
  // The imported decryption key is reused across items; it is non-extractable.
  const [localKey, setLocalKey] = useState<ImportedKey | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [showCleanup, setShowCleanup] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [consoleMode, setConsoleMode] = useState<ConsoleMode | null>(null);
  const [loginNotice, setLoginNotice] = useState<string | null>(null);
  const [showKeys, setShowKeys] = useState(false);
  const hostSessionEpoch = useRef(0);
  // Bumped on each tab change so responses for the previous tab are ignored.
  const queueGeneration = useRef(0);
  // The active tab. Callbacks from an earlier render, such as a bulk action that
  // finishes after a tab change, refresh this tab and not the one they captured.
  const activeBucket = useRef<CapacityBucket>("write");

  // Token consoles ask the router, without a token, whether hardware-key mode is on.
  useEffect(() => {
    if (host.config?.auth !== "token") return;
    let active = true;
    probeConsoleMode()
      .then((mode) => {
        if (!active) return;
        setConsoleMode(mode);
        if (!mode?.hardwareKeyMode) {
          clearHardwareSession();
          setTokens((current) => (isHardwareSession(current) ? loadTokens() : current));
        }
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [host.config]);

  useEffect(() => {
    if (!host.config) return;
    for (const [key, cssVar] of Object.entries(THEME_VARS)) {
      const value = host.config.theme[key as keyof UiTheme];
      if (value !== undefined) document.documentElement.style.setProperty(cssVar, value);
    }
  }, [host.config]);

  const expireHostSession = useCallback(() => {
    hostSessionEpoch.current += 1;
    setShowKeys(false);
    setLoading(false);
    setLoadingMore(false);
    setSelected(null);
    setBulkSelected(new Set());
    setLocalKey(null);
    setShowCleanup(false);
    setStats(null);
    setItems([]);
    setTotal(0);
    setCounts({});
    setNotice(null);
    if (isHardwareSession(tokens)) {
      // The router ended the console session: go back to the security key sign-in.
      clearHardwareSession();
      setLoginNotice(HARDWARE_SESSION_ENDED);
      setTokens(null);
      setError(null);
      return;
    }
    setError(HOST_UNAUTHORIZED);
  }, [tokens]);

  const refresh = useCallback(async () => {
    if (!tokens) return;
    const epoch = hostSessionEpoch.current;
    const generation = queueGeneration.current;
    const stale = () => generation !== queueGeneration.current || isStaleHostResult(tokens, epoch, hostSessionEpoch.current);
    const active = activeBucket.current;
    setLoading(true);
    setError(null);
    try {
      const others = BUCKETS.filter((other) => other !== active);
      const [queue, nextStats, ...otherQueues] = await Promise.all([
        listQueue(tokens, QUEUE_PAGE_SIZE, 0, active),
        fetchStats(tokens),
        ...others.map((other) => listQueue(tokens, 1, 0, other)),
      ]);
      if (stale()) return;
      setItems(queue.items);
      setTotal(queue.total);
      setStats(nextStats);
      const nextCounts: Partial<Record<CapacityBucket, number>> = { [active]: queue.total };
      others.forEach((other, index) => {
        nextCounts[other] = otherQueues[index]?.total;
      });
      setCounts(nextCounts);
      setBulkSelected(new Set());
    } catch (err) {
      if (stale()) return;
      if (sessionExpired(tokens, err)) expireHostSession();
      setError(refreshErrorMessage(err, tokens));
    } finally {
      if (!stale()) setLoading(false);
    }
  }, [tokens, bucket, expireHostSession]);

  const loadMore = useCallback(async () => {
    if (!tokens || loadingMore || items.length >= total) return;
    const epoch = hostSessionEpoch.current;
    const generation = queueGeneration.current;
    const stale = () => generation !== queueGeneration.current || isStaleHostResult(tokens, epoch, hostSessionEpoch.current);
    setLoadingMore(true);
    setError(null);
    try {
      const queue = await listQueue(tokens, QUEUE_PAGE_SIZE, items.length, bucket);
      if (stale()) return;
      setItems((current) => {
        const byId = new Map(current.map((item) => [item.quarantine_id, item]));
        for (const item of queue.items) byId.set(item.quarantine_id, item);
        return [...byId.values()];
      });
      setTotal(queue.total);
    } catch (err) {
      if (stale()) return;
      if (sessionExpired(tokens, err)) expireHostSession();
      else setError(errorMessage(err, "load more failed"));
    } finally {
      if (!stale()) setLoadingMore(false);
    }
  }, [items.length, loadingMore, tokens, total, bucket, expireHostSession]);

  // refresh and loadMore report every failure through setError and never reject;
  // the catch only satisfies no-floating-promises at these fire-and-forget sites.
  const startRefresh = useCallback(() => {
    refresh().catch(() => undefined);
  }, [refresh]);

  useEffect(startRefresh, [startRefresh]);

  const connect = (next: AdminTokens) => {
    saveTokens(next);
    setTokens(next);
  };

  const signedIn = (session: HardwareSession) => {
    saveHardwareSession(session);
    setLoginNotice(null);
    setError(null);
    setTokens(session);
  };

  const disconnect = () => {
    if (isHardwareSession(tokens)) {
      signOut(tokens).catch(() => undefined);
      clearHardwareSession();
    } else {
      clearTokens();
    }
    setTokens(null);
    setShowKeys(false);
    setSelected(null);
    setBulkSelected(new Set());
    setLocalKey(null);
    setStats(null);
    setItems([]);
    setCounts({});
  };

  // Adds an optional token at the point an action needs it.
  const addToken = (scope: "review" | "cleanup", value: string) => {
    if (!tokens || tokens === "host" || isHardwareSession(tokens)) return;
    const next = { ...tokens, [scope]: value };
    saveTokens(next);
    setTokens(next);
  };

  const selectBucket = (next: CapacityBucket) => {
    if (next === bucket) return;
    queueGeneration.current += 1;
    activeBucket.current = next;
    setLoadingMore(false);
    setSelected(null);
    setBulkSelected(new Set());
    setItems([]);
    setTotal(0);
    setBucket(next);
  };

  const actionEpoch = hostSessionEpoch.current;
  const onAction = (message: string) => {
    if (tokens !== null && isManagedSession(tokens) && actionEpoch !== hostSessionEpoch.current) return;
    setNotice(message);
    setSelected(null);
    startRefresh();
  };

  const onBulkDone = (message: string, failed: readonly string[]) => {
    onAction(message);
    if (failed.length > 0) setError(`failed for ${failed.length}: ${failed.join(", ")}`);
  };

  const canReview = tokens !== null && hasScope(tokens, "review");
  const bulkItems = items.filter((item) => bulkSelected.has(item.quarantine_id));

  if (!host.config) {
    return (
      <div className="mx-auto flex min-h-dvh max-w-6xl flex-col gap-4 px-3 py-4 sm:px-5 sm:py-6">
        <Banner kind="error" text={host.error ?? "invalid host configuration"} />
      </div>
    );
  }

  if (consoleMode?.hardwareKeyMode && !isHardwareSession(tokens)) {
    return (
      <HardwareLogin mode={consoleMode} embed={host.config.chrome.embed} notice={loginNotice} onSignedIn={signedIn} />
    );
  }

  if (!tokens) return <ConnectScreen onConnect={connect} embed={host.config.chrome.embed} />;

  return (
    <div data-testid="console" className={host.config.chrome.embed ? "flex flex-col gap-4" : "mx-auto flex min-h-dvh max-w-[96rem] flex-col gap-4 px-3 py-4 sm:px-5 sm:py-6"}>
      {(host.config.chrome.header || host.config.chrome.embed) && (
        <header className="flex flex-wrap items-center gap-2">
          {!host.config.chrome.embed && host.config.chrome.branding && (
            <div className="flex items-center gap-2">
              <span
                className="inline-block h-2.5 w-2.5 rounded-full"
                style={{ backgroundColor: "var(--mr-accent)" }}
              />
              <h1 className="text-base font-semibold tracking-tight">{host.config.productName} - Quarantine</h1>
            </div>
          )}
          <div className="ml-auto flex items-center gap-2">
            {consoleMode && tokens !== "host" && (
              <button
                onClick={() => setShowKeys((v) => !v)}
                data-testid="security-keys-toggle"
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                  showKeys
                    ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                    : "border-zinc-700 text-zinc-300 hover:bg-zinc-800"
                }`}
              >
                Security keys
              </button>
            )}
            <button
              onClick={() => setShowCleanup((v) => !v)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                showCleanup
                  ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                  : "border-zinc-700 text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              Cleanup
            </button>
            <button
              onClick={startRefresh}
              disabled={loading}
              data-testid="refresh"
              className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 disabled:opacity-40"
            >
              {loading ? "loading..." : "Refresh"}
            </button>
            {tokens !== "host" && <button
              onClick={disconnect}
              className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-400 hover:bg-zinc-800"
            >
              {isHardwareSession(tokens) ? "Sign out" : "Disconnect"}
            </button>}
          </div>
        </header>
      )}

      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}

      {stats && <StatsBar stats={stats} counts={counts} active={bucket} onSelectBucket={selectBucket} />}

      {showKeys && consoleMode && (
        <SecurityKeysPanel
          session={tokens}
          hardwareKeyMode={consoleMode.hardwareKeyMode}
          onUnauthorized={expireHostSession}
        />
      )}

      {showCleanup && (
        <CleanupPanel
          tokens={tokens}
          onDone={onAction}
          onUnauthorized={expireHostSession}
          onAddToken={(value) => addToken("cleanup", value)}
        />
      )}

      {bulkItems.length > 0 && (
        <BulkBar
          items={bulkItems}
          tokens={tokens}
          onDone={onBulkDone}
          onClear={() => setBulkSelected(new Set())}
          onUnauthorized={expireHostSession}
        />
      )}

      <div className={`grid grid-cols-1 gap-4 ${selected ? "lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]" : ""}`}>
        <div className="min-w-0">
          <QueueView
            key={bucket}
            items={items}
            total={total}
            selectedId={selected?.quarantine_id ?? null}
            loadingMore={loadingMore}
            emptyText={EMPTY_TEXT[bucket]}
            bulk={canReview ? { selected: bulkSelected, onChange: setBulkSelected } : undefined}
            onLoadMore={() => {
              loadMore().catch(() => undefined);
            }}
            onNavigate={setSelected}
            onSelect={(item) =>
              setSelected((current) =>
                current?.quarantine_id === item.quarantine_id ? null : item,
              )
            }
          />
        </div>
        {selected && (
          <div className="min-w-0">
            <ItemDetail
              onUnauthorized={expireHostSession}
              item={selected}
              tokens={tokens}
              onAction={onAction}
              onClose={() => setSelected(null)}
              localKey={localKey}
              onKeyImported={setLocalKey}
              onAddReviewToken={(value) => addToken("review", value)}
            />
          </div>
        )}
      </div>

      <footer className="mt-auto pt-4 text-center text-[11px] text-zinc-600">
        {footerText(tokens)} Decryption is local (WebCrypto); the router never sees the
        decryption key.
      </footer>
    </div>
  );
}
