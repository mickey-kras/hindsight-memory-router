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
import type { CapacityBucket, DecryptedQuarantineObject, QuarantineItemSummary, QuarantineQueueResponse, QuarantineStats } from "./lib/types";
import { BUCKET_LABEL, BUCKETS, bucketOf, shortId, writerLabel } from "./lib/format";
import { itemTitle } from "./lib/itemSummary";
import { loadTheme, saveTheme, type Theme } from "./lib/theme";
import { ConnectScreen } from "./components/ConnectScreen";
import { groupKey, QueueView, type QueueStatus } from "./components/QueueView";
import { ItemDetail, type ImportedKey } from "./components/ItemDetail";
import { CleanupPanel } from "./components/CleanupPanel";
import { Banner } from "./components/Banner";
import { BulkBar } from "./components/BulkBar";
import { HardwareLogin } from "./components/HardwareLogin";
import { SecurityKeysPanel } from "./components/SecurityKeysPanel";
import { listDecryptKeys, type DecryptKeys } from "./lib/prfDecrypt";
import { SessionBar } from "./components/SessionBar";
import { BottomTabs, MoreSheet, PageHeader, Sidebar, useMediaQuery, WarningStrip, WIDE_QUERY, type View } from "./components/Shell";
import { Button, CARD, Dialog, Kbd } from "./components/ui";
import { bulkFailureText, describeError, warningLines, type BulkFailure } from "./lib/reviewText";
import { KeyRound, LogOut } from "lucide-react";

const QUEUE_PAGE_SIZE = 100;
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

function sessionText(session: AdminSession): string {
  if (session === "host") return "Signed in through the host. The host manages authentication.";
  if (isHardwareSession(session)) return "Each action asks for a touch. The decryption key stays in this tab until you sign out.";
  return "Tokens stay in this tab (sessionStorage).";
}

const SUBTITLE: Record<View, string> = {
  write: "Writes held before they reached memory. Nothing is stored until you approve it.",
  read: "Reads that the router blocked, and recalled memories that looked unsafe.",
  security: "Calls that the router refused. Audit records only: nothing was stored or returned.",
  cleanup: "Storage of the quarantine, and deletion of held items.",
  keys: "Security keys sign in, confirm each action, and decrypt new items.",
};

const PAGE_TITLE: Record<View, string> = { ...BUCKET_LABEL, cleanup: "Cleanup", keys: "Security keys" };

// Items that wait for a reconcile or a finalize step. The router filters one status at a time.
const ACTION_STATUSES = ["review_side_effect_started", "review_side_effect_completed"] as const;
const ACTION_PAGE_SIZE = 500;

// One page of a list. "action" merges the two statuses that wait for a reconcile or a finalize step:
// it loads all their pages, so the merged list is complete and sorted.
async function loadList(
  tokens: AdminSession,
  bucket: CapacityBucket,
  wouldPass: boolean,
  status: QueueStatus,
  offset: number,
): Promise<QuarantineQueueResponse> {
  if (status !== "action") return listQueue(tokens, QUEUE_PAGE_SIZE, offset, bucket, wouldPass, status);
  const loadAll = async (entry: (typeof ACTION_STATUSES)[number]): Promise<QuarantineQueueResponse["items"]> => {
    const items: QuarantineQueueResponse["items"] = [];
    for (;;) {
      const page = await listQueue(tokens, ACTION_PAGE_SIZE, items.length, bucket, wouldPass, entry);
      items.push(...page.items);
      if (page.items.length === 0 || items.length >= page.total) return items;
    }
  };
  const lists = await Promise.all(ACTION_STATUSES.map(loadAll));
  const items = lists.flat().sort((a, b) => a.created_at.localeCompare(b.created_at));
  return { items, total: items.length };
}

// The hardware-key session with the end time that the router last gave for its token.
function renewedSession(tokens: AdminSession | null, expiry: { token: string; expiresAt: string } | null): HardwareSession | null {
  if (tokens === null || !isHardwareSession(tokens) || expiry?.token !== tokens.token) return null;
  return { ...tokens, expiresAt: expiry.expiresAt };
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
  const [theme, setTheme] = useState<Theme>(loadTheme);
  const [stats, setStats] = useState<QuarantineStats | null>(null);
  const [items, setItems] = useState<QuarantineItemSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<QuarantineItemSummary | null>(null);
  const [view, setView] = useState<View>("write");
  const [bucket, setBucket] = useState<CapacityBucket>("write");
  const [status, setStatus] = useState<QueueStatus>("pending");
  const [cleanOnly, setCleanOnly] = useState(false);
  const [counts, setCounts] = useState<Partial<Record<CapacityBucket, number>>>({});
  const [statusCounts, setStatusCounts] = useState<Partial<Record<QueueStatus, number>>>({});
  const [bulkSelected, setBulkSelected] = useState<ReadonlySet<string>>(new Set());
  const [bulkResult, setBulkResult] = useState<{ message: string; failed: readonly BulkFailure[] } | null>(null);
  // Titles of the items decrypted in this tab. Titles only: the content stays in the detail.
  const [decryptedTitles, setDecryptedTitles] = useState<ReadonlyMap<string, string>>(new Map());
  // The imported decryption key is reused across items; it is non-extractable.
  const [localKey, setLocalKey] = useState<ImportedKey | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [moreOpen, setMoreOpen] = useState(false);
  const [consoleMode, setConsoleMode] = useState<ConsoleMode | null>(null);
  // The router ended the hardware-key session; the console asks for the key again in place.
  const [sessionEnded, setSessionEnded] = useState(false);
  // The latest end time from the router for the session with this token.
  const [sessionExpiry, setSessionExpiry] = useState<{ token: string; expiresAt: string } | null>(null);
  // Decrypt keys of the security keys; null with a token session or an older router.
  const [decryptKeys, setDecryptKeys] = useState<DecryptKeys | null>(null);
  const [decryptKeysVersion, setDecryptKeysVersion] = useState(0);
  const wide = useMediaQuery(WIDE_QUERY);
  const hostSessionEpoch = useRef(0);
  // Bumped on each list change so responses for the previous list are ignored.
  const queueGeneration = useRef(0);
  // The active list. Callbacks from an earlier render, such as a bulk action that
  // finishes after a list change, refresh this list and not the one they captured.
  const activeBucket = useRef<CapacityBucket>("write");
  // The active filter and status, for the same reason.
  const activeCleanOnly = useRef(false);
  const activeStatus = useRef<QueueStatus>("pending");

  const changeTheme = (next: Theme) => {
    saveTheme(next);
    setTheme(next);
  };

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

  const clearPageState = useCallback(() => {
    setSelected(null);
    setBulkSelected(new Set());
    setBulkResult(null);
    setLocalKey(null);
    setDecryptedTitles(new Map());
    setStats(null);
    setItems([]);
    setTotal(0);
    setCounts({});
    setStatusCounts({});
  }, []);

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
    clearPageState();
    setView((current) => (current === "keys" || current === "cleanup" ? activeBucket.current : current));
    setNotice(null);
    setError(HOST_UNAUTHORIZED);
  }, [tokens, clearPageState]);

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

  // Reads the end time of the hardware-key session. It does not depend on the
  // queue requests, and a router without the route keeps the time from sign-in.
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
    const listStatus = activeStatus.current;
    setLoading(true);
    setError(null);
    try {
      syncSessionExpiry();
      const [queue, nextStats, pending, postponed, open, ...bucketTotals] = await Promise.all([
        loadList(tokens, active, clean, listStatus, 0),
        fetchStats(tokens),
        listQueue(tokens, 1, 0, active, clean, "pending"),
        listQueue(tokens, 1, 0, active, clean, "postponed"),
        listQueue(tokens, 1, 0, active, clean),
        ...BUCKETS.map((entry) => listQueue(tokens, 1, 0, entry)),
      ]);
      if (stale()) return;
      setItems(queue.items);
      setTotal(queue.total);
      setStats(nextStats);
      setStatusCounts({ pending: pending.total, postponed: postponed.total, action: open.total - pending.total - postponed.total });
      const nextCounts: Partial<Record<CapacityBucket, number>> = {};
      BUCKETS.forEach((entry, index) => {
        nextCounts[entry] = bucketTotals[index]?.total;
      });
      setCounts(nextCounts);
      // Keep only the selected items that are still in the list.
      setBulkSelected((current) => new Set(queue.items.filter((item) => current.has(item.quarantine_id)).map((item) => item.quarantine_id)));
      setUpdatedAt(Date.now());
    } catch (err) {
      if (stale()) return;
      if (sessionExpired(tokens, err)) expireHostSession();
      // An ended hardware-key session shows its own sign-in prompt.
      if (!(isHardwareSession(tokens) && sessionExpired(tokens, err))) setError(refreshErrorMessage(err, tokens));
    } finally {
      if (!stale()) setLoading(false);
    }
  }, [tokens, bucket, cleanOnly, status, expireHostSession, syncSessionExpiry]);

  const loadMore = useCallback(async () => {
    if (!tokens || loadingMore || items.length >= total) return;
    const epoch = hostSessionEpoch.current;
    const generation = queueGeneration.current;
    const stale = () => generation !== queueGeneration.current || isStaleHostResult(tokens, epoch, hostSessionEpoch.current);
    setLoadingMore(true);
    setError(null);
    try {
      const queue = await loadList(tokens, bucket, cleanOnly, status, items.length);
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
  }, [items.length, loadingMore, tokens, total, bucket, cleanOnly, status, expireHostSession]);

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
    setMoreOpen(false);
    setView(activeBucket.current);
    clearPageState();
  };

  // Adds an optional token at the point an action needs it.
  const addToken = (scope: "review" | "cleanup", value: string) => {
    if (!tokens || tokens === "host" || isHardwareSession(tokens)) return;
    const next = { ...tokens, [scope]: value };
    saveTokens(next);
    setTokens(next);
  };

  // A new list, filter or status: drop the loaded page and its selection.
  const resetList = () => {
    queueGeneration.current += 1;
    setLoadingMore(false);
    setSelected(null);
    setBulkSelected(new Set());
    setItems([]);
    setTotal(0);
  };

  const toggleCleanOnly = (next: boolean) => {
    if (next === cleanOnly) return;
    resetList();
    activeCleanOnly.current = next;
    setCleanOnly(next);
  };

  const selectStatus = (next: QueueStatus) => {
    if (next === status) return;
    resetList();
    activeStatus.current = next;
    setStatus(next);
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
    resetList();
    activeBucket.current = next;
    activeStatus.current = "pending";
    setStatus("pending");
    setStatusCounts({});
    setBucket(next);
  };

  const showView = (next: View) => {
    setMoreOpen(false);
    setView(next);
    if (next !== "cleanup" && next !== "keys") selectBucket(next);
  };

  // Opens an item by ID, in the list that holds it.
  const openItem = async (quarantineId: string) => {
    if (!tokens) return;
    const epoch = hostSessionEpoch.current;
    const generation = queueGeneration.current;
    // A list or filter change, or an ended session, drops the result.
    const stale = () => generation !== queueGeneration.current || isStaleHostResult(tokens, epoch, hostSessionEpoch.current);
    setError(null);
    try {
      const { record } = await fetchItem(tokens, quarantineId);
      if (stale()) return;
      const target = bucketOf(record);
      setView(target);
      selectBucket(target);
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
    setBulkSelected(new Set());
    onAction(message);
    if (failed.length > 0) setBulkResult({ message, failed });
  };

  const onDecrypted = useCallback((record: QuarantineItemSummary, decrypted: DecryptedQuarantineObject) => {
    setDecryptedTitles((current) => new Map(current).set(record.quarantine_id, itemTitle(record, decrypted)));
  }, []);

  if (!host.config) {
    return (
      <div className="mx-auto flex min-h-dvh max-w-6xl flex-col gap-4 px-3 py-4 sm:px-5 sm:py-6">
        <Banner kind="error" text={host.error ?? "invalid host configuration"} />
      </div>
    );
  }

  const chrome = host.config.chrome;
  if (consoleMode?.hardwareKeyMode && !isHardwareSession(tokens)) {
    return (
      <HardwareLogin mode={consoleMode} embed={chrome.embed} productName={host.config.productName} theme={theme} onTheme={changeTheme} onSignedIn={signedIn} />
    );
  }

  if (!tokens) {
    return <ConnectScreen onConnect={connect} embed={chrome.embed} productName={host.config.productName} theme={theme} onTheme={changeTheme} />;
  }

  const canReview = hasScope(tokens, "review");
  const bulkItems = items.filter((item) => bulkSelected.has(item.quarantine_id));
  const firstBulk = bulkItems[0];
  const warnings = stats?.warnings;
  const warned = new Set(BUCKETS.filter((entry) => warnings !== undefined && warningLines(warnings, entry).length > 0));
  const expiryWindowDays = warnings?.expiry_warning_days ?? 7;
  const showKeys = consoleMode !== null && tokens !== "host";
  const reviewView = view !== "cleanup" && view !== "keys";
  // The open item's group, oldest first, for its position and the previous and next item.
  const group = selected
    ? items.filter((item) => groupKey(item) === groupKey(selected)).sort((a, b) => a.created_at.localeCompare(b.created_at))
    : [];
  const groupIndex = selected ? group.findIndex((item) => item.quarantine_id === selected.quarantine_id) : -1;
  const neighbour = (step: number) => {
    const next = group[groupIndex + step];
    return next ? () => setSelected(next) : undefined;
  };
  const detailOnly = !wide && selected !== null && reviewView;
  const nav = { view, onView: showView, counts, warned, showKeys };

  const sessionCard = (
    <div className={`${CARD} flex flex-col gap-2.5 p-3`} data-testid="session-card">
      <div className="flex items-center gap-2 text-sm font-medium">
        <KeyRound aria-hidden="true" className="size-4 text-muted" />
        {isHardwareSession(tokens) ? "Security key" : tokens === "host" ? "Host session" : "Admin tokens"}
      </div>
      {isHardwareSession(tokens) && !sessionEnded && (
        <SessionBar session={liveSession ?? tokens} ended={false} onEnded={sessionLapsed} onSignedIn={signedIn} />
      )}
      <p className="text-xs text-muted">{sessionText(tokens)}</p>
      {tokens !== "host" && (
        <Button tone="secondary" size="sm" icon={LogOut} onClick={disconnect}>
          {isHardwareSession(tokens) ? "Sign out" : "Disconnect"}
        </Button>
      )}
    </div>
  );

  const listPanel = (
    <QueueView
      key={`${bucket}-${status}`}
      items={items}
      total={total}
      selectedId={selected?.quarantine_id ?? null}
      loadingMore={loadingMore}
      emptyText={status === "pending" ? `No ${PAGE_TITLE[bucket].toLowerCase()} to review.` : "No items in this status."}
      status={status}
      statusCounts={statusCounts}
      onStatus={selectStatus}
      wouldPass={cleanOnly}
      onWouldPass={toggleCleanOnly}
      compact={selected !== null || !wide}
      decryptedTitles={decryptedTitles}
      expiryWindowDays={expiryWindowDays}
      bulk={canReview ? { selected: bulkSelected, onChange: setBulkSelected } : undefined}
      onLoadMore={() => {
        loadMore().catch(() => undefined);
      }}
      onNavigate={setSelected}
      onSelect={(item) => setSelected((current) => (current?.quarantine_id === item.quarantine_id ? null : item))}
    />
  );

  const detailPanel = selected && (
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
      onDecrypted={onDecrypted}
      narrow={!wide}
      expiryWindowDays={expiryWindowDays}
      position={
        groupIndex >= 0
          ? {
              text: `${groupIndex + 1} of ${group.length}${selected.writer_id ? ` in ${writerLabel(selected)}` : ""}`,
              onPrevious: neighbour(-1),
              onNext: neighbour(1),
            }
          : undefined
      }
    />
  );

  let page;
  if (moreOpen && !wide) {
    page = <MoreSheet onView={showView} showKeys={showKeys} theme={theme} onTheme={changeTheme} session={sessionCard} onClose={() => setMoreOpen(false)} />;
  } else if (view === "cleanup") {
    page = <CleanupPanel tokens={tokens} stats={stats} onDone={onAction} onUnauthorized={expireHostSession} onAddToken={(value) => addToken("cleanup", value)} />;
  } else if (view === "keys" && consoleMode) {
    page = (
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
    );
  } else if (detailOnly) {
    page = detailPanel;
  } else {
    page = (
      <div className={`grid min-h-0 flex-1 grid-cols-1 gap-6 ${selected && wide ? "xl:grid-cols-[minmax(22rem,2fr)_minmax(0,3fr)] lg:grid-cols-[minmax(20rem,1fr)_minmax(0,1.4fr)]" : ""}`}>
        <div className="flex min-w-0 flex-col gap-3">
          {listPanel}
          {bulkItems.length > 0 && firstBulk && (
            <BulkBar
              items={bulkItems}
              tokens={tokens}
              localKey={localKey}
              onDone={onBulkDone}
              onReevaluated={onReevaluated}
              onClear={() => setBulkSelected(new Set())}
              onUnauthorized={expireHostSession}
              groupTotal={items.filter((item) => groupKey(item) === groupKey(firstBulk)).length}
            />
          )}
          {wide && (
            <p className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-muted" data-testid="shortcuts">
              <Kbd>j</Kbd>
              <Kbd>k</Kbd> move <Kbd>x</Kbd> select <Kbd>d</Kbd> decrypt <Kbd>a</Kbd>
              <Kbd>r</Kbd>
              <Kbd>p</Kbd> approve · reject · postpone (asks to confirm)
            </p>
          )}
        </div>
        {selected && wide && <div className="min-w-0 border-line xl:border-l xl:pl-6">{detailPanel}</div>}
      </div>
    );
  }

  const header = !detailOnly && !(moreOpen && !wide) && (
    <PageHeader
      title={PAGE_TITLE[view]}
      count={reviewView ? counts[bucket] : undefined}
      subtitle={SUBTITLE[view]}
      refresh={chrome.header || chrome.embed ? { updatedAt, loading, onRefresh: startRefresh } : null}
    />
  );

  const embedNav = chrome.embed && (
    <nav aria-label="Review" role="tablist" data-testid="stats" className="flex flex-wrap gap-1">
      {[...BUCKETS, "cleanup" as const, ...(showKeys ? ["keys" as const] : [])].map((entry) => (
        <button
          key={entry}
          type="button"
          role="tab"
          aria-selected={view === entry}
          data-testid={entry === "keys" ? "security-keys-toggle" : entry === "cleanup" ? "nav-cleanup" : `tab-${entry}`}
          onClick={() => showView(entry)}
          className={`rounded-lg px-3 py-1.5 text-sm ${view === entry ? "bg-brand/12 font-medium text-brand-fg" : "text-muted hover:bg-raised"}`}
        >
          {PAGE_TITLE[entry]}
          {entry !== "cleanup" && entry !== "keys" && <span className="ml-1.5 text-xs">{counts[entry] ?? "…"}</span>}
        </button>
      ))}
      {tokens !== "host" && (
        <Button tone="ghost" size="sm" icon={LogOut} onClick={disconnect} className="ml-auto">
          {isHardwareSession(tokens) ? "Sign out" : "Disconnect"}
        </Button>
      )}
    </nav>
  );

  const main = (
    <main className={`flex min-w-0 flex-1 flex-col gap-4 ${chrome.embed ? "" : `px-4 py-5 sm:px-6 lg:px-8 ${wide ? "" : "pb-24"}`}`}>
      {embedNav}
      {isHardwareSession(tokens) && sessionEnded && (
        <SessionBar session={liveSession ?? tokens} ended onEnded={sessionLapsed} onSignedIn={signedIn} />
      )}
      {isHardwareSession(tokens) && !sessionEnded && !wide && !moreOpen && !chrome.embed && (
        <SessionBar session={liveSession ?? tokens} ended={false} onEnded={sessionLapsed} onSignedIn={signedIn} onlyWhenLow />
      )}
      {chrome.embed && isHardwareSession(tokens) && !sessionEnded && (
        <SessionBar session={liveSession ?? tokens} ended={false} onEnded={sessionLapsed} onSignedIn={signedIn} />
      )}
      {header}
      {reviewView && !detailOnly && !(moreOpen && !wide) && warnings && <WarningStrip lines={warningLines(warnings, bucket)} />}
      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}
      {page}
      {bulkResult && (
        <Dialog
          title={bulkResult.message}
          testId="bulk-result"
          onClose={() => setBulkResult(null)}
          footer={
            <>
              <Button tone="secondary" onClick={() => setBulkResult(null)}>
                Close
              </Button>
              <Button
                tone="primary"
                data-testid="bulk-select-again"
                onClick={() => {
                  setBulkSelected(new Set(bulkResult.failed.map((entry) => entry.id).filter((id) => items.some((item) => item.quarantine_id === id))));
                  setBulkResult(null);
                }}
              >
                Select these again
              </Button>
            </>
          }
        >
          <p className="text-muted">{bulkFailureText(bulkResult.failed)}</p>
          <ul className="flex max-h-72 flex-col divide-y divide-line overflow-y-auto rounded-lg border border-line">
            {bulkResult.failed.map((entry) => {
              const record = items.find((item) => item.quarantine_id === entry.id);
              return (
                <li key={entry.id} className="flex flex-col gap-0.5 px-3 py-2">
                  <span className="font-medium" title={entry.id}>
                    {record ? itemTitle(record) : shortId(entry.id)}
                  </span>
                  <span className="text-xs text-danger-fg">{entry.reason}</span>
                </li>
              );
            })}
          </ul>
        </Dialog>
      )}
    </main>
  );

  if (chrome.embed) {
    return (
      <div data-testid="console" className="flex flex-col gap-4">
        {main}
      </div>
    );
  }

  return (
    <div data-testid="console" className="flex min-h-dvh">
      {wide && (
        <Sidebar
          {...nav}
          productName={chrome.header && chrome.branding ? host.config.productName : null}
          theme={theme}
          onTheme={changeTheme}
          session={sessionCard}
        />
      )}
      {main}
      {!wide && !detailOnly && <BottomTabs {...nav} moreOpen={moreOpen} onMore={() => setMoreOpen(!moreOpen)} />}
    </div>
  );
}
