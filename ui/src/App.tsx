import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  fetchItem,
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
  fetchSessionExpiry,
  isHardwareSession,
  probeConsoleMode,
  signOut,
  type ConsoleMode,
  type HardwareSession,
} from "./lib/hardwareKey";
import { ConfigError, resolveUiConfig, THEME_VARS, type ResolvedUiConfig, type UiTheme } from "./lib/config";
import type { CapacityBucket, QuarantineItemSummary, QuarantineStats } from "./lib/types";
import { BUCKETS, bucketOf } from "./lib/format";
import { ConnectScreen } from "./components/ConnectScreen";
import { StatsBar } from "./components/StatsBar";
import { groupKey, QueueView } from "./components/QueueView";
import { ItemDetail, type ImportedKey } from "./components/ItemDetail";
import { CleanupPanel } from "./components/CleanupPanel";
import { Banner } from "./components/Banner";
import { BulkBar } from "./components/BulkBar";
import { HardwareLogin } from "./components/HardwareLogin";
import { SecurityKeysPanel } from "./components/SecurityKeysPanel";
import { listDecryptKeys, type DecryptKeys } from "./lib/prfDecrypt";
import { SessionBar } from "./components/SessionBar";
import { bulkFailureText, describeError, warningTexts, type BulkFailure } from "./lib/reviewText";

const QUEUE_PAGE_SIZE = 100;
const EMPTY_TEXT: Record<CapacityBucket, string> = {
  write: "No blocked writes to review.",
  read: "No blocked reads to review.",
  security: "No security events to review.",
};
const HOST_UNAUTHORIZED = "401 unauthorized - sign in through the host, then refresh";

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
  return describeError(err, fallback).text;
}

function refreshErrorMessage(err: unknown, session: AdminSession): string {
  if (isUnauthorized(err) && !isHardwareSession(session)) {
    if (session === "host") return HOST_UNAUTHORIZED;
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
  if (isHardwareSession(session)) return "Security key session in sessionStorage only; each action asks for a touch. The decryption key stays in memory until you sign out, replace it, or close the tab.";
  return "Tokens in sessionStorage only.";
}

// The hardware-key session with the end time that the router last gave for its token.
function renewedSession(tokens: AdminSession | null, expiry: { token: string; expiresAt: string } | null): HardwareSession | null {
  if (tokens === null || !isHardwareSession(tokens) || expiry?.token !== tokens.token) return null;
  return { ...tokens, expiresAt: expiry.expiresAt };
}

function toggleClass(on: boolean): string {
  return on ? "border-sky-500/50 bg-sky-500/15 text-sky-200" : "border-zinc-700 text-zinc-300 hover:bg-zinc-800";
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
  const [cleanOnly, setCleanOnly] = useState(false);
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
  // The router ended the hardware-key session; the console asks for the key again in place.
  const [sessionEnded, setSessionEnded] = useState(false);
  // The latest end time from the router for the session with this token.
  const [sessionExpiry, setSessionExpiry] = useState<{ token: string; expiresAt: string } | null>(null);
  const [showKeys, setShowKeys] = useState(false);
  // Decrypt keys of the security keys; null with a token session or an older router.
  const [decryptKeys, setDecryptKeys] = useState<DecryptKeys | null>(null);
  const [decryptKeysVersion, setDecryptKeysVersion] = useState(0);
  const hostSessionEpoch = useRef(0);
  // Bumped on each tab change so responses for the previous tab are ignored.
  const queueGeneration = useRef(0);
  // The active tab. Callbacks from an earlier render, such as a bulk action that
  // finishes after a tab change, refresh this tab and not the one they captured.
  const activeBucket = useRef<CapacityBucket>("write");
  // The active filter, for the same reason.
  const activeCleanOnly = useRef(false);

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

  const liveSession = useMemo(() => renewedSession(tokens, sessionExpiry), [tokens, sessionExpiry]);
  // A reload of the tab starts from the renewed time.
  useEffect(() => {
    if (liveSession && !sessionEnded) saveHardwareSession(liveSession);
  }, [liveSession, sessionEnded]);

  const expireHostSession = useCallback(() => {
    hostSessionEpoch.current += 1;
    setLoading(false);
    setLoadingMore(false);
    if (isHardwareSession(tokens)) {
      // The router ended the console session. Only the session is gone: the page
      // state stays in memory, with the selected item, the decrypted view, and
      // the non-extractable decryption key. Sign out, Replace key, or a closed
      // tab clears the key.
      clearHardwareSession();
      setSessionEnded(true);
      return;
    }
    setShowKeys(false);
    setSelected(null);
    setBulkSelected(new Set());
    setLocalKey(null);
    setShowCleanup(false);
    setStats(null);
    setItems([]);
    setTotal(0);
    setCounts({});
    setNotice(null);
    setError(HOST_UNAUTHORIZED);
  }, [tokens]);

  // Reads the end time of the hardware-key session. It does not depend on the
  // queue requests, and a router without the route keeps the time from sign-in.
  useEffect(() => {
    if (tokens === null || !isHardwareSession(tokens)) {
      setDecryptKeys(null);
      return;
    }
    let active = true;
    listDecryptKeys(tokens)
      .then((keys) => {
        if (active) setDecryptKeys(keys);
      })
      // A router without the route has no security-key decryption.
      .catch(() => {
        if (active) setDecryptKeys(null);
      });
    return () => {
      active = false;
    };
  }, [tokens, decryptKeysVersion]);

  const syncSessionExpiry = useCallback(() => {
    if (tokens === null || !isHardwareSession(tokens)) return;
    const epoch = hostSessionEpoch.current;
    fetchSessionExpiry(tokens)
      .then((expiresAt) => {
        if (epoch !== hostSessionEpoch.current) return;
        // The router only moves the end time forward, so a late answer does not undo a renewal.
        setSessionExpiry((current) =>
          current?.token === tokens.token && Date.parse(current.expiresAt) >= Date.parse(expiresAt) ? current : { token: tokens.token, expiresAt },
        );
      })
      .catch(() => undefined);
  }, [tokens]);

  // A confirmed action that failed later still renewed the session, so the
  // router decides if the time ran out.
  const sessionLapsed = useCallback(() => {
    if (tokens === null || !isHardwareSession(tokens)) return;
    const epoch = hostSessionEpoch.current;
    fetchSessionExpiry(tokens)
      .then((expiresAt) => {
        if (epoch !== hostSessionEpoch.current) return;
        if (Date.parse(expiresAt) > Date.now()) setSessionExpiry({ token: tokens.token, expiresAt });
        else expireHostSession();
      })
      .catch(() => {
        if (epoch === hostSessionEpoch.current) expireHostSession();
      });
  }, [tokens, expireHostSession]);

  const refresh = useCallback(async () => {
    if (!tokens) return;
    const epoch = hostSessionEpoch.current;
    const generation = queueGeneration.current;
    const stale = () => generation !== queueGeneration.current || isStaleHostResult(tokens, epoch, hostSessionEpoch.current);
    const active = activeBucket.current;
    const clean = activeCleanOnly.current;
    setLoading(true);
    setError(null);
    try {
      const others = BUCKETS.filter((other) => other !== active);
      syncSessionExpiry();
      const [queue, nextStats, ...otherQueues] = await Promise.all([
        listQueue(tokens, QUEUE_PAGE_SIZE, 0, active, clean),
        fetchStats(tokens),
        ...others.map((other) => listQueue(tokens, 1, 0, other, clean)),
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
      // An ended hardware-key session shows its own sign-in prompt.
      if (!(isHardwareSession(tokens) && sessionExpired(tokens, err))) setError(refreshErrorMessage(err, tokens));
    } finally {
      if (!stale()) setLoading(false);
    }
  }, [tokens, bucket, cleanOnly, expireHostSession, syncSessionExpiry]);

  const loadMore = useCallback(async () => {
    if (!tokens || loadingMore || items.length >= total) return;
    const epoch = hostSessionEpoch.current;
    const generation = queueGeneration.current;
    const stale = () => generation !== queueGeneration.current || isStaleHostResult(tokens, epoch, hostSessionEpoch.current);
    setLoadingMore(true);
    setError(null);
    try {
      const queue = await listQueue(tokens, QUEUE_PAGE_SIZE, items.length, bucket, cleanOnly);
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
  }, [items.length, loadingMore, tokens, total, bucket, cleanOnly, expireHostSession]);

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
    // A new sign-in before the old session ended leaves no second session open.
    if (isHardwareSession(tokens) && !sessionEnded) signOut(tokens).catch(() => undefined);
    // Answers that are pending for the old session do not apply to the new one.
    hostSessionEpoch.current += 1;
    saveHardwareSession(session);
    setSessionEnded(false);
    setError(null);
    setTokens(session);
  };

  const disconnect = () => {
    hostSessionEpoch.current += 1;
    if (isHardwareSession(tokens)) {
      signOut(tokens).catch(() => undefined);
      clearHardwareSession();
    } else {
      clearTokens();
    }
    setTokens(null);
    setSessionEnded(false);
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

  const toggleCleanOnly = () => {
    queueGeneration.current += 1;
    activeCleanOnly.current = !cleanOnly;
    setLoadingMore(false);
    setSelected(null);
    setBulkSelected(new Set());
    setItems([]);
    setTotal(0);
    setCleanOnly(!cleanOnly);
  };

  // Puts new scan results on the loaded items.
  const onReevaluated = (records: readonly QuarantineItemSummary[]) => {
    const results = new Map(records.map((record) => [record.quarantine_id, record.reevaluation]));
    setItems((current) =>
      current.map((entry) => (results.has(entry.quarantine_id) ? { ...entry, reevaluation: results.get(entry.quarantine_id) } : entry)),
    );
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

  // Opens an item by ID, on the tab that holds it.
  const openItem = async (quarantineId: string) => {
    if (!tokens) return;
    const epoch = hostSessionEpoch.current;
    const generation = queueGeneration.current;
    // A tab or filter change, or an ended session, drops the result.
    const stale = () => generation !== queueGeneration.current || isStaleHostResult(tokens, epoch, hostSessionEpoch.current);
    setError(null);
    try {
      const { record } = await fetchItem(tokens, quarantineId);
      if (stale()) return;
      selectBucket(bucketOf(record));
      setSelected(record);
    } catch (err) {
      if (stale()) return;
      if (sessionExpired(tokens, err)) expireHostSession();
      else setError(errorMessage(err, "open item failed"));
    }
  };

  const actionEpoch = hostSessionEpoch.current;
  const onAction = (message: string) => {
    if (tokens !== null && isManagedSession(tokens) && actionEpoch !== hostSessionEpoch.current) return;
    setNotice(message);
    setSelected(null);
    startRefresh();
  };

  const onBulkDone = (message: string, failed: readonly BulkFailure[]) => {
    onAction(message);
    if (failed.length > 0) setError(bulkFailureText(failed));
  };

  const canReview = tokens !== null && hasScope(tokens, "review");
  const bulkItems = items.filter((item) => bulkSelected.has(item.quarantine_id));
  // IDs of the loaded items in the group of the open item.
  const selectedGroup = selected
    ? items.filter((item) => groupKey(item) === groupKey(selected)).map((item) => item.quarantine_id)
    : [];
  const warnings = stats?.warnings ? warningTexts(stats.warnings) : [];

  if (!host.config) {
    return (
      <div className="mx-auto flex min-h-dvh max-w-6xl flex-col gap-4 px-3 py-4 sm:px-5 sm:py-6">
        <Banner kind="error" text={host.error ?? "invalid host configuration"} />
      </div>
    );
  }

  if (consoleMode?.hardwareKeyMode && !isHardwareSession(tokens)) {
    return (
      <HardwareLogin mode={consoleMode} embed={host.config.chrome.embed} onSignedIn={signedIn} />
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
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${toggleClass(showKeys)}`}
              >
                Security keys
              </button>
            )}
            <button
              onClick={() => setShowCleanup((v) => !v)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${toggleClass(showCleanup)}`}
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

      {isHardwareSession(tokens) && (
        <SessionBar session={liveSession ?? tokens} ended={sessionEnded} onEnded={sessionLapsed} onSignedIn={signedIn} />
      )}

      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}

      {warnings.length > 0 && (
        <div data-testid="queue-warnings" className="flex flex-col gap-2">
          {warnings.map((text) => (
            <Banner key={text} kind="warn" text={text} />
          ))}
        </div>
      )}

      {stats && <StatsBar stats={stats} counts={counts} active={bucket} onSelectBucket={selectBucket} />}

      {showKeys && consoleMode && (
        <SecurityKeysPanel
          session={tokens}
          hardwareKeyMode={consoleMode.hardwareKeyMode}
          onUnauthorized={expireHostSession}
          onChanged={() => {
            syncSessionExpiry();
            setDecryptKeysVersion((version) => version + 1);
          }}
          decryptKeys={decryptKeys}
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
          localKey={localKey}
          onDone={onBulkDone}
          onReevaluated={onReevaluated}
          onClear={() => setBulkSelected(new Set())}
          onUnauthorized={expireHostSession}
        />
      )}

      <div className={`grid grid-cols-1 gap-4 ${selected ? "lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]" : ""}`}>
        <div className="flex min-w-0 flex-col gap-2">
          <label className="flex items-center gap-2 text-xs text-zinc-400">
            <input type="checkbox" checked={cleanOnly} onChange={toggleCleanOnly} data-testid="clean-only" />
            <span>Show only the items that pass the current rules</span>
          </label>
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
              hardwareKeyMode={consoleMode?.hardwareKeyMode === true || isHardwareSession(tokens)}
              securityKeys={decryptKeys}
              onAddReviewToken={(value) => addToken("review", value)}
              onReevaluated={(record) => onReevaluated([record])}
              onOpenItem={(id) => {
                openItem(id).catch(() => undefined);
              }}
              sameGroup={canReview ? { others: selectedGroup.length - 1, onSelect: () => setBulkSelected(new Set(selectedGroup)) } : undefined}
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
