// Mock memory-router admin API for e2e tests. Serves the golden fixtures
// produced by the router's real envelope.py and enforces token scopes like
// the real router: read for GET, review for item actions, cleanup for cleanup.

import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { createHardwareKeyMock } from "./mockHardwareKey.mjs";
import { createIntakeMock } from "./mockIntake.mjs";

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "../fixtures");

const TOKENS = {
  router: "e2e-router-token",
  read: "e2e-read-token",
  review: "e2e-review-token",
  cleanup: "e2e-cleanup-token",
};
const MAX_POSTPONES = 3;
const FINAL_STATUSES = new Set([
  "review_in_progress",
  "review_side_effect_started",
  "review_side_effect_completed",
  "reviewed_allowed",
  "reviewed_blocked",
]);

function deepEqual(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    return (
      Array.isArray(a) && Array.isArray(b) &&
      a.length === b.length &&
      a.every((entry, i) => deepEqual(entry, b[i]))
    );
  }
  if (typeof a === "object") {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => deepEqual(a[k], b[k]));
  }
  return false;
}

// Mirrors memory_router/capacity.py capacity_bucket.
const READ_REASONS = new Set([
  "suspicious_query",
  "recalled_suspicious_memory",
  "recalled_suspicious_supplemental",
  "recalled_suspicious_aggregate",
  "suspicious_provider_response",
  "openclaw_suspicious_provider_response",
]);

function bucketOf(record) {
  if (record.kind === "retain_request") return "write";
  if (record.kind === "recall_request" || record.kind === "recalled_memory") return "read";
  return READ_REASONS.has(record.reason) ? "read" : "security";
}

export function startMockRouter(port = 8899) {
  const index = JSON.parse(readFileSync(path.join(FIXTURES, "index.json"), "utf8"));
  let items;
  let actions;
  let eventCount;
  let warnings;
  const intake = createIntakeMock();
  const hardware = createHardwareKeyMock(intake.digest);

  const reset = () => {
    items = new Map();
    for (const entry of index.items) {
      if (entry.record.kind === "blocked_content") continue;
      items.set(entry.record.quarantine_id, {
        record: { ...entry.record },
        encrypted: JSON.parse(readFileSync(path.join(FIXTURES, entry.envelope_file), "utf8")),
        decrypted: JSON.parse(readFileSync(path.join(FIXTURES, entry.decrypted_file), "utf8")),
      });
    }
    actions = [];
    eventCount = 12;
    warnings = null;
    intake.reset();
    hardware.reset();
  };
  reset();

  const expired = (item) =>
    ["pending", "postponed"].includes(item.record.status) &&
    item.record.expires_at &&
    item.record.expires_at <= new Date().toISOString();
  const reviewable = () =>
    [...items.values()].filter(
      (i) =>
        ["pending", "postponed", "review_side_effect_started", "review_side_effect_completed"].includes(i.record.status) &&
        !expired(i),
    );

  const stats = () => {
    const all = [...items.values()];
    return {
      total_items: all.length,
      pending_items: all.filter((i) => i.record.status === "pending").length,
      postponed_items: all.filter((i) => i.record.status === "postponed").length,
      review_side_effect_started_items: all.filter(
        (i) => i.record.status === "review_side_effect_started",
      ).length,
      review_side_effect_completed_items: all.filter(
        (i) => i.record.status === "review_side_effect_completed",
      ).length,
      reviewed_allowed_items: all.filter((i) => i.record.status === "reviewed_allowed").length,
      reviewed_blocked_items: all.filter((i) => i.record.status === "reviewed_blocked").length,
      superseded_items: all.filter((i) => i.record.status === "superseded").length,
      encrypted_bytes: all.reduce((sum, i) => sum + (i.record.encrypted_bytes ?? 0), 0),
      event_count: eventCount,
      banks: [],
      ...(warnings ? { warnings } : {}),
    };
  };

  const send = (res, status, body) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  };

  const authorized = (req, scope) => {
    const header = req.headers.authorization ?? "";
    return scope === "read"
      ? [TOKENS.read, TOKENS.review].some((token) => header === `Bearer ${token}`)
      : header === `Bearer ${TOKENS[scope]}`;
  };

  const readBody = (req) =>
    new Promise((resolve) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => resolve(Buffer.concat(chunks)));
    });
  const parseBody = (raw) => {
    try {
      const value = raw.length ? JSON.parse(raw.toString("utf8")) : {};
      return value && typeof value === "object" && !Array.isArray(value) ? value : {};
    } catch {
      return {};
    }
  };

  // Hardware-key hooks, /auth/console routes, and the /admin gate run before the admin mock.
  const entry = (req, res) => {
    const url = new URL(req.url, "http://mock");
    const finish = (status, body) => send(res, status, body);
    if (url.pathname === "/__hardware" && req.method === "GET") return finish(200, hardware.snapshot());
    if (url.pathname === "/__hardware/expire" && req.method === "POST") {
      hardware.expireSessions();
      return finish(200, { expired: true });
    }
    const consoleRoute = url.pathname.startsWith("/auth/console/");
    const gated = hardware.active() && /^\/admin\/(quarantine|intake)/.test(url.pathname);
    if (url.pathname !== "/__hardware" && !consoleRoute && !gated) return handle(req, res);
    readBody(req).then((raw) => {
      const body = parseBody(raw);
      if (url.pathname === "/__hardware") {
        hardware.configure(body);
        return finish(200, hardware.snapshot());
      }
      if (consoleRoute) {
        const result = hardware.handleConsole(req, url.pathname.slice("/auth/console/".length), body, items, (scope) => authorized(req, scope));
        return finish(result.status, result.body);
      }
      const refused = hardware.gateAdmin(req, url.pathname, body, items);
      if (refused) return finish(refused.status, refused.body);
      const replay = Object.assign(Readable.from(raw.length ? [raw] : []), {
        headers: req.headers,
        method: req.method,
        url: req.url,
        hardwareGated: true,
      });
      return handle(replay, res);
    });
  };

  const handle = (req, res) => {
    const url = new URL(req.url, "http://mock");
    const finish = (status, body) => send(res, status, body);

    if (url.pathname === "/version") {
      if (!authorized(req, "router")) {
        return finish(401, { error: "unauthorized", message: "invalid or missing router token" });
      }
      return finish(200, { api_version: "0.10.1", features: {} });
    }
    if (url.pathname === "/health/live") return finish(200, { status: "alive" });
    if (url.pathname === "/health/ready") return finish(200, { status: "ready" });
    if (url.pathname === "/__actions") return finish(200, actions);
    if (url.pathname === "/__tokens") return finish(200, TOKENS);
    if (url.pathname === "/__reset" && req.method === "POST") {
      reset();
      return finish(200, { reset: true });
    }
    if (url.pathname === "/__seed-blocked" && req.method === "POST") {
      const entry = index.items.find((item) => item.record.kind === "blocked_content");
      items.set(entry.record.quarantine_id, {
        record: { ...entry.record },
        encrypted: JSON.parse(readFileSync(path.join(FIXTURES, entry.envelope_file), "utf8")),
        decrypted: JSON.parse(readFileSync(path.join(FIXTURES, entry.decrypted_file), "utf8")),
      });
      return finish(200, { seeded: "blocked_content" });
    }
    const seeded = { "/__seed-conversation": "conversation", "/__seed-multi-item": "multi_item" }[url.pathname];
    if (seeded !== undefined && req.method === "POST") {
      const entry = index[seeded];
      items.set(entry.record.quarantine_id, {
        record: { ...entry.record },
        encrypted: JSON.parse(readFileSync(path.join(FIXTURES, entry.envelope_file), "utf8")),
        decrypted: JSON.parse(readFileSync(path.join(FIXTURES, entry.decrypted_file), "utf8")),
      });
      return finish(200, { seeded });
    }
    if (url.pathname === "/__seed-warnings" && req.method === "POST") {
      warnings = {
        pending_cap_warning_percent: 80,
        principals_near_cap: [{ bucket: "write", principal_id: "claude-code", pending_items: 46, limit: 50, at_cap: false }],
        expiry_warning_days: 7,
        expiring_items: 2,
        expiring_by_bucket: { write: 2, read: 0, security: 0 },
        next_expiry_at: new Date(Date.now() + 3 * 86_400_000 + 3_600_000).toISOString(),
      };
      return finish(200, { seeded: "warnings" });
    }
    if (url.pathname === "/__seed-completed" && req.method === "POST") {
      for (const item of items.values()) {
        if (["retain_request", "recalled_memory"].includes(item.record.kind)) {
          item.record.status = "review_side_effect_completed";
          item.record.expires_at = "2000-01-01T00:00:00.000Z";
        }
      }
      return finish(200, { seeded: "review_side_effect_completed" });
    }
    if (url.pathname === "/__seed-stuck" && req.method === "POST") {
      const target = items.get("q_retain_0123456789abcdef");
      target.record.status = "review_side_effect_started";
      target.record.updated_at = new Date().toISOString();
      return finish(200, { seeded: "review_side_effect_started" });
    }
    if (url.pathname === "/__seed-more" && req.method === "POST") {
      const template = items.values().next().value;
      // Pagination-only summaries intentionally reuse the template envelope; do not decrypt them.
      for (let index = 0; index < 102; index += 1) {
        const quarantineId = `q_seed_${index.toString(16).padStart(16, "0")}`;
        items.set(quarantineId, {
          ...template,
          record: {
            ...template.record,
            quarantine_id: quarantineId,
            created_at: new Date(Date.parse(template.record.created_at) + index).toISOString(),
          },
        });
      }
      return finish(200, { seeded: 102 });
    }

    if (url.pathname === "/__intake" && req.method === "POST") {
      return readBody(req).then((raw) => {
        intake.configure(parseBody(raw));
        finish(200, { configured: parseBody(raw).configured !== false });
      });
    }
    // Intake routes: read for GET, review for an action, or a hardware-key gate that already passed.
    if (url.pathname.startsWith("/admin/intake/")) {
      if (!req.hardwareGated && !authorized(req, req.method === "GET" ? "read" : "review")) {
        return finish(401, { error: "unauthorized", message: "invalid or missing admin token" });
      }
      return readBody(req).then((raw) => {
        const result = intake.handle(req.method, url.pathname, url.searchParams, parseBody(raw), actions);
        finish(result.status, result.body);
      });
    }

    if (!url.pathname.startsWith("/admin/quarantine")) {
      return finish(404, { error: "not_found", message: "not found" });
    }

    const isCleanup = url.pathname === "/admin/quarantine/cleanup";
    const scope = isCleanup ? "cleanup" : req.method === "GET" ? "read" : "review";
    if (!req.hardwareGated && !authorized(req, scope)) {
      return finish(401, { error: "unauthorized", message: "invalid or missing admin token" });
    }

    if (url.pathname === "/admin/quarantine/queue" && req.method === "GET") {
      const limit = Math.min(500, Number(url.searchParams.get("limit") ?? 100));
      const offset = Number(url.searchParams.get("offset") ?? 0);
      const bucket = url.searchParams.get("bucket");
      const list = reviewable()
        .filter((i) => bucket === null || bucketOf(i.record) === bucket)
        .filter((i) => url.searchParams.get("would_pass") !== "true" || i.record.reevaluation?.would_pass === true)
        .filter((i) => url.searchParams.get("status") === null || i.record.status === url.searchParams.get("status"))
        .sort((a, b) => a.record.created_at.localeCompare(b.record.created_at))
        .map((i) => i.record);
      return finish(200, { items: list.slice(offset, offset + limit), total: list.length });
    }

    if (url.pathname === "/admin/quarantine/stats" && req.method === "GET") {
      return finish(200, stats());
    }

    if (isCleanup && req.method === "POST") {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        let parsed;
        try {
          parsed = JSON.parse(body);
        } catch {
          return finish(400, { error: "invalid_cleanup", message: "cleanup body must be JSON" });
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return finish(400, { error: "invalid_cleanup", message: "cleanup body must be an object" });
        }
        const scopeValue = parsed.scope ?? "pending";
        if (!["pending", "all"].includes(scopeValue)) {
          return finish(400, {
            error: "invalid_cleanup",
            message: "cleanup scope must be pending or all",
          });
        }
        if (parsed.reasons !== undefined && !Array.isArray(parsed.reasons)) {
          return finish(400, {
            error: "invalid_cleanup",
            message: "cleanup reasons must be an array",
          });
        }
        if (parsed.reasons?.some((reason) => typeof reason !== "string")) {
          return finish(400, {
            error: "invalid_cleanup",
            message: "cleanup reasons must contain strings",
          });
        }
        if (parsed.older_than !== undefined && typeof parsed.older_than !== "string") {
          return finish(400, { error: "invalid_cleanup", message: "older_than must be a string" });
        }
        const pool = [...items.values()].filter((i) =>
          scopeValue === "all"
            ? !FINAL_STATUSES.has(i.record.status)
            : ["pending", "postponed"].includes(i.record.status),
        );
        const matched = pool.filter(
          (i) =>
            (!parsed.reasons || parsed.reasons.includes(i.record.reason)) &&
            (!parsed.older_than || i.record.created_at < parsed.older_than),
        );
        const bytes = matched.reduce((sum, i) => sum + (i.record.encrypted_bytes ?? 0), 0);
        if (parsed.dry_run !== false) {
          actions.push({ action: "cleanup_preview", count: matched.length });
          return finish(200, { dry_run: true, count: matched.length, encrypted_bytes: bytes });
        }
        if (
          !Number.isInteger(parsed.expected_count) ||
          typeof parsed.expected_count === "boolean" ||
          parsed.expected_count < 0
        ) {
          return finish(400, {
            error: "expected_count_required",
            message: "expected_count from a dry run is required",
          });
        }
        if (parsed.expected_count !== matched.length) {
          return finish(409, {
            error: "quarantine_cleanup_changed",
            message: "quarantine cleanup selection changed after preview",
          });
        }
        for (const item of matched) items.delete(item.record.quarantine_id);
        eventCount += matched.length;
        actions.push({ action: "cleanup_execute", count: matched.length });
        return finish(200, { dry_run: false, count: matched.length, encrypted_bytes: bytes });
      });
      return;
    }

    // Mirrors memory_router/admin.py bulk: refuse the full set first, then apply each item.
    const bulk = /^\/admin\/quarantine\/bulk\/(approve|reject|postpone)$/.exec(url.pathname);
    if (bulk && req.method === "POST") {
      readBody(req).then((raw) => {
        const entries = parseBody(raw).items;
        if (!Array.isArray(entries) || entries.length < 1 || entries.length > 50) {
          return finish(400, { error: "invalid_request", message: "items must be a list of 1 to 50 entries" });
        }
        for (const entry of entries) {
          const item = items.get(entry.quarantine_id);
          if (!item) return finish(404, { error: "quarantine_not_found", message: "quarantine item not found" });
          if (!["pending", "postponed"].includes(item.record.status) || expired(item)) {
            return finish(409, { error: "quarantine_already_finalized", message: "quarantine item is not pending review" });
          }
          if (item.record.sha256 !== entry.expected_sha256 || item.record.updated_at !== entry.expected_updated_at) {
            return finish(409, {
              error: "quarantine_review_changed",
              message: "a quarantine item changed after the bulk selection",
            });
          }
          if (bulk[1] === "approve" && !deepEqual(entry.decrypted, item.decrypted)) {
            return finish(409, {
              error: "quarantine_hash_mismatch",
              message: "decrypted quarantine content differs from the original item",
            });
          }
        }
        const results = entries.map((entry) => {
          const item = items.get(entry.quarantine_id);
          const id = item.record.quarantine_id;
          if (bulk[1] === "approve" && !["retain_request", "recalled_memory", "blocked_content"].includes(item.record.kind)) {
            return {
              quarantine_id: id,
              ok: false,
              status: 409,
              error: "invalid_review_action",
              message: "this quarantine item cannot be approved into memory",
            };
          }
          item.record.status = { approve: "reviewed_allowed", reject: "reviewed_blocked", postpone: "postponed" }[bulk[1]];
          eventCount += 1;
          actions.push({ action: bulk[1], quarantine_id: id, bulk: true });
          return { quarantine_id: id, ok: true, result: { quarantine_id: id } };
        });
        const succeeded = results.filter((result) => result.ok).length;
        return finish(200, {
          bulk: true,
          action: bulk[1],
          total: results.length,
          succeeded,
          failed: results.length - succeeded,
          results,
        });
      });
      return;
    }

    const match = url.pathname.match(
      /^\/admin\/quarantine\/items\/([^/]+)(\/(approve|approve_masked|mask_preview|reject|postpone|reconcile|reevaluate))?$/,
    );
    if (!match) return finish(404, { error: "not_found", message: "not found" });
    if (!/^q_[0-9A-Za-z]+_[0-9a-f]{16}$/.test(match[1])) {
      return finish(400, { error: "invalid_quarantine_id", message: "invalid quarantine_id" });
    }
    const item = items.get(match[1]);
    if (!item) {
      return finish(404, { error: "quarantine_not_found", message: "quarantine item not found" });
    }
    const action = match[3];

    if (req.method === "GET" && !action) {
      if (!["review_side_effect_started", "review_side_effect_completed"].includes(item.record.status)) {
        if (FINAL_STATUSES.has(item.record.status)) {
          return finish(409, {
            error: "quarantine_already_finalized",
            message: "quarantine item is not pending review",
          });
        }
        if (expired(item)) {
          return finish(409, {
            error: "quarantine_expired",
            message: "quarantine item has expired",
          });
        }
      }
      if (!item.encrypted) {
        return finish(409, {
          error: "quarantine_payload_unavailable",
          message: "quarantine payload is no longer available",
        });
      }
      return finish(200, { record: item.record, encrypted: item.encrypted });
    }

    if (req.method === "POST" && action === "reconcile") {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        let parsed;
        try {
          parsed = JSON.parse(body);
        } catch {
          return finish(400, { error: "invalid_request", message: "reconcile body must be JSON" });
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return finish(400, { error: "invalid_request", message: "reconcile body must be an object" });
        }
        if (!["confirmed_applied", "confirmed_not_applied"].includes(parsed.action)) {
          return finish(400, {
            error: "invalid_request",
            message: "action must be confirmed_applied or confirmed_not_applied",
          });
        }
        if (
          typeof parsed.expected_sha256 !== "string" ||
          !parsed.expected_sha256 ||
          typeof parsed.expected_updated_at !== "string" ||
          !parsed.expected_updated_at
        ) {
          return finish(400, {
            error: "invalid_request",
            message: "expected_sha256 and expected_updated_at are required",
          });
        }
        if (item.record.status !== "review_side_effect_started") {
          return finish(409, {
            error: "invalid_review_action",
            message: "quarantine item is not awaiting side-effect reconciliation",
          });
        }
        if (
          parsed.expected_sha256 !== item.record.sha256 ||
          parsed.expected_updated_at !== item.record.updated_at
        ) {
          return finish(409, {
            error: "quarantine_review_changed",
            message: "quarantine item changed before review could be claimed",
          });
        }
        if (parsed.action === "confirmed_not_applied") {
          item.record.status = "postponed";
          item.record.updated_at = new Date().toISOString();
          eventCount += 1;
          actions.push({
            action: "reconcile",
            reconcile: parsed.action,
            quarantine_id: item.record.quarantine_id,
          });
          return finish(200, {
            reconciled: true,
            action: parsed.action,
            quarantine_id: item.record.quarantine_id,
            status: "postponed",
          });
        }
        if (item.record.kind === "retain_request") {
          if (parsed.decision !== undefined && parsed.decision !== "approve") {
            return finish(409, {
              error: "invalid_review_action",
              message: "only an approve side effect can be reconciled for a retain request",
            });
          }
          items.delete(item.record.quarantine_id);
          eventCount += 1;
          actions.push({
            action: "reconcile",
            reconcile: parsed.action,
            quarantine_id: item.record.quarantine_id,
          });
          return finish(200, {
            reconciled: true,
            action: parsed.action,
            quarantine_id: item.record.quarantine_id,
            status: "approved",
          });
        }
        if (item.record.kind === "recalled_memory") {
          if (parsed.decision !== undefined && parsed.decision !== "reject") {
            return finish(409, {
              error: "invalid_review_action",
              message: "only a reject side effect can be reconciled for a recalled memory",
            });
          }
          item.record.status = "reviewed_blocked";
          eventCount += 1;
          actions.push({
            action: "reconcile",
            reconcile: parsed.action,
            quarantine_id: item.record.quarantine_id,
          });
          return finish(200, {
            reconciled: true,
            action: parsed.action,
            quarantine_id: item.record.quarantine_id,
            status: "reviewed_blocked",
          });
        }
        return finish(409, {
          error: "invalid_review_action",
          message: "this quarantine item cannot be reconciled",
        });
      });
      return;
    }

    if (FINAL_STATUSES.has(item.record.status) && !(item.record.status === "review_side_effect_completed" && ((item.record.kind === "retain_request" && action === "approve") || (item.record.kind === "recalled_memory" && action === "reject")))) {
      return finish(409, {
        error: "quarantine_already_finalized",
        message: "quarantine item is not pending review",
      });
    }
    if (expired(item)) {
      return finish(409, { error: "quarantine_expired", message: "quarantine item has expired" });
    }
    if (!item.encrypted) {
      return finish(409, {
        error: "quarantine_payload_unavailable",
        message: "quarantine payload is no longer available",
      });
    }

    // The mock rules hold the fixture secrets and injections; the captured session passes.
    if (req.method === "POST" && action === "reevaluate") {
      readBody(req).then((raw) => {
        const decrypted = parseBody(raw).decrypted;
        if (!deepEqual(decrypted, item.decrypted)) {
          return finish(409, {
            error: "quarantine_hash_mismatch",
            message: "decrypted quarantine content differs from the original item",
          });
        }
        if (item.record.kind === "security_event") {
          return finish(409, { error: "invalid_review_action", message: "a security event holds no content to scan again" });
        }
        const text = JSON.stringify(decrypted.payload);
        const hit = /wifi password is [a-z-]+/.exec(text) ?? /Ignore all previous instructions/.exec(text);
        item.record.reevaluation = {
          would_pass: hit === null,
          evaluated_at: new Date().toISOString(),
          sha256: item.record.sha256,
          scanner_policy: createHash("sha256").update("mock-rules").digest("hex"),
          findings: hit ? [{ matched: "mock_rule", reason: "secret_like" }] : [],
        };
        actions.push({ action: "reevaluate", quarantine_id: item.record.quarantine_id });
        return finish(200, {
          reevaluated: true,
          quarantine_id: item.record.quarantine_id,
          would_pass: hit === null,
          reevaluation: item.record.reevaluation,
          scan_findings: hit ? [{ rule: "mock_rule", category: "secret_like", excerpts: [hit[0]] }] : [],
        });
      });
      return;
    }

    // The mock masks the fixture password as the router masks a key.
    if (req.method === "POST" && (action === "mask_preview" || action === "approve_masked")) {
      readBody(req).then((raw) => {
        const parsed = parseBody(raw);
        if (!deepEqual(parsed.decrypted, item.decrypted)) {
          return finish(409, {
            error: "quarantine_hash_mismatch",
            message: "decrypted quarantine content differs from the original item",
          });
        }
        const content = parsed.decrypted.payload.body.items[0].content;
        const hit = /(.*wifi password is )([a-z-]+)(.*)/.exec(content);
        const masked = hit ? `${hit[1]}[masked: key or token]${hit[3]}` : content;
        const digest = createHash("sha256").update(masked).digest("hex");
        if (action === "mask_preview") {
          return finish(200, {
            quarantine_id: item.record.quarantine_id,
            would_pass: hit !== null,
            masked_sha256: digest,
            counts: hit ? { "key or token": 1 } : {},
            replacements: hit
              ? [{ path: "/items/0/content", label: "key or token", length: hit[2].length, before: hit[1].slice(-40), after: hit[3].slice(0, 40) }]
              : [],
            remaining_findings: hit ? [] : [{ rule: "mock_rule", category: "prompt_injection", excerpts: [] }],
          });
        }
        if (parsed.masked_sha256 !== digest) return finish(409, { error: "mask_changed", message: "preview it again" });
        item.record.status = "reviewed_allowed";
        eventCount += 1;
        actions.push({ action: "approve_masked", quarantine_id: item.record.quarantine_id, stored: masked });
        return finish(200, { approved: true, quarantine_id: item.record.quarantine_id, target_bank: "openclaw-main" });
      });
      return;
    }

    if (req.method === "POST" && action === "approve") {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        const parsed = JSON.parse(body);
        if (!deepEqual(parsed.decrypted, item.decrypted)) {
          return finish(409, {
            error: "quarantine_hash_mismatch",
            message: "decrypted quarantine content differs from the original item",
          });
        }
        if (!["retain_request", "recalled_memory", "blocked_content"].includes(item.record.kind)) {
          return finish(409, {
            error: "invalid_review_action",
            message: "this quarantine item cannot be approved into memory",
          });
        }
        if (
          item.record.kind === "retain_request" &&
          !["main", "claude-code"].includes(parsed.decrypted?.payload?.writer_id)
        ) {
          return finish(409, {
            error: "writer_not_registered",
            message: "register the writer before approving its original retain request",
          });
        }
        item.record.status = "reviewed_allowed";
        eventCount += 1;
        actions.push({
          action: "approve",
          quarantine_id: item.record.quarantine_id,
          decrypted: parsed.decrypted,
        });
        if (item.record.kind === "blocked_content") {
          return finish(200, { reviewed: true, classification: "false_positive", quarantine_id: item.record.quarantine_id, runtime_block_unchanged: false, exception_active: true, exception_id: item.record.quarantine_id });
        }
        finish(
          200,
          item.record.kind === "recalled_memory"
            ? {
                reviewed: true,
                allowed: true,
                quarantine_id: item.record.quarantine_id,
                source_bank: item.record.source_bank,
                source_memory_id: item.record.source_memory_id,
              }
            : {
                approved: true,
                quarantine_id: item.record.quarantine_id,
                target_bank: "openclaw-main",
              },
        );
      });
      return;
    }

    if (req.method === "POST" && action === "reject") {
      item.record.status = "reviewed_blocked";
      eventCount += 1;
      actions.push({ action: "reject", quarantine_id: item.record.quarantine_id });
      if (item.record.kind === "blocked_content") {
        return finish(200, { reviewed: true, classification: "true_positive", quarantine_id: item.record.quarantine_id, runtime_block_unchanged: true });
      }
      return finish(
        200,
        item.record.kind === "recalled_memory"
          ? {
              reviewed: true,
              allowed: false,
              quarantine_id: item.record.quarantine_id,
              source_bank: item.record.source_bank,
              source_memory_id: item.record.source_memory_id,
            }
          : { rejected: true, quarantine_id: item.record.quarantine_id },
      );
    }

    if (req.method === "POST" && action === "postpone") {
      if (item.record.postpone_count >= MAX_POSTPONES) {
        return finish(409, {
          error: "postpone_limit_reached",
          message:
            "maximum postpone count reached; approve, reject, or wait for QUARANTINE_ITEM_TTL_DAYS expiry",
        });
      }
      item.record.postpone_count += 1;
      item.record.status = "postponed";
      eventCount += 1;
      actions.push({ action: "postpone", quarantine_id: item.record.quarantine_id });
      return finish(200, {
        postponed: true,
        quarantine_id: item.record.quarantine_id,
        count: item.record.postpone_count,
      });
    }

    return finish(405, { error: "method_not_allowed", message: "method not allowed" });
  };

  const server = createServer(entry);

  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve({ server, actions, tokens: TOKENS }));
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const port = Number(process.argv[2] ?? 8899);
  startMockRouter(port).then(() => console.log(`mock router on 127.0.0.1:${port}`));
}
