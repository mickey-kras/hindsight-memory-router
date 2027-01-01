// Hardware-key console mode for the e2e mock router. It verifies real ES256
// assertions from the Chromium virtual authenticator with node:crypto, binds
// each step-up challenge to one action, and refuses admin tokens when on.

import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
// The item that the mock encrypts again when a security key gets a decrypt key.
const REWRAPPED_ITEM = "q_retain_0123456789abcdef";

const ORIGIN = `http://localhost:${process.env.UI_PORT ?? 4173}`;
const RP_ID = "localhost";
const SESSION_RE = /^Bearer (mrhk_[0-9a-f]{32}\.[A-Za-z0-9_-]{43})$/;
const ITEM_ACTION = /^\/admin\/quarantine\/items\/([^/]+)\/(approve|approve_masked|reject|postpone|reconcile)$/;
// Recipient key ids that the mode route reports as attested.
const RECIPIENTS = ["a".repeat(64), "b".repeat(64)];
const BULK_ACTION = /^\/admin\/quarantine\/bulk\/(approve|reject|postpone)$/;
const INTAKE_BULK = /^\/admin\/intake\/bulk\/(approve|remove)$/;
const INTAKE_ACTION = /^\/admin\/intake\/documents\/([^/]+)\/(approve|reject|remove)$/;

const sha256 = (value) => createHash("sha256").update(value).digest();
const reference = (rawId) => sha256(Buffer.from(rawId, "base64url")).toString("hex");
const canonical = (value) =>
  JSON.stringify(value, (_key, entry) =>
    entry && typeof entry === "object" && !Array.isArray(entry)
      ? Object.fromEntries(Object.keys(entry).sort().map((key) => [key, entry[key] ?? null]))
      : entry,
  );

// intakeDigest(documentId) returns the file SHA-256 of an intake document, or null.
export function createHardwareKeyMock(intakeDigest = () => null) {
  let state;
  const reset = () => {
    state = {
      configured: false,
      mode: false,
      postponeStepUp: false,
      credentials: new Map(),
      decryptKeys: [],
      challenges: new Map(),
      sessions: new Map(),
      confirmations: [],
    };
  };
  reset();

  const fail = (status, error, message = error) => ({ status, body: { error, message } });

  const options = (purpose, binding, session, only = null) => {
    const id = randomBytes(16).toString("hex");
    const challenge = randomBytes(32).toString("base64url");
    state.challenges.set(id, { purpose, binding, session, challenge });
    return {
      challenge_id: id,
      public_key: {
        challenge,
        timeout: 60000,
        rpId: RP_ID,
        allowCredentials: [...state.credentials.values()]
          .filter((entry) => only === null || entry.ref === only)
          .map((entry) => ({ id: entry.id, type: "public-key" })),
        userVerification: "required",
      },
    };
  };

  // Checks clientData, rpIdHash, UP+UV flags and the ES256 signature.
  const verifyAssertion = (challenge, credential) => {
    const stored = state.credentials.get(reference(credential?.rawId ?? ""));
    if (!stored) return null;
    const response = credential.response ?? {};
    const clientData = Buffer.from(response.clientDataJSON ?? "", "base64url");
    const authData = Buffer.from(response.authenticatorData ?? "", "base64url");
    let parsed;
    try {
      parsed = JSON.parse(clientData.toString("utf8"));
    } catch {
      return null;
    }
    if (parsed.type !== "webauthn.get" || parsed.challenge !== challenge || parsed.origin !== ORIGIN) return null;
    if (authData.length < 37 || !authData.subarray(0, 32).equals(sha256(RP_ID))) return null;
    if ((authData[32] & 0x05) !== 0x05) return null;
    const signed = Buffer.concat([authData, sha256(clientData)]);
    const signature = Buffer.from(response.signature ?? "", "base64url");
    if (!verify("sha256", signed, { key: stored.publicKey, dsaEncoding: "der" }, signature)) return null;
    const count = authData.readUInt32BE(33);
    if ((count !== 0 || stored.signCount !== 0) && count <= stored.signCount) return null;
    stored.signCount = count;
    return stored;
  };

  const consume = (challengeId, purpose, session) => {
    const entry = state.challenges.get(challengeId);
    state.challenges.delete(challengeId);
    if (!entry || entry.purpose !== purpose || entry.session !== session) return null;
    return entry;
  };

  const sessionOf = (req) => {
    const token = SESSION_RE.exec(req.headers.authorization ?? "")?.[1];
    return token && state.sessions.has(token) ? token : null;
  };

  // Returns an error, or the credential reference that confirmed the binding.
  const confirm = (session, stepUp, binding) => {
    if (!stepUp || typeof stepUp.challenge_id !== "string" || typeof stepUp.credential !== "object") {
      return fail(400, "hardware_key_step_up_required", "a fresh security key confirmation is required");
    }
    const entry = consume(stepUp.challenge_id, "step_up", session);
    if (!entry) return fail(401, "hardware_key_challenge_invalid");
    if (entry.binding !== canonical(binding)) return fail(409, "hardware_key_binding_mismatch");
    const stored = verifyAssertion(entry.challenge, stepUp.credential);
    if (!stored) return fail(401, "hardware_key_assertion_invalid");
    state.confirmations.push({ ...binding, credential: stored.ref });
    return { ref: stored.ref };
  };

  const itemBinding = (action, quarantineId, item, detail = {}) => ({
    action,
    quarantine_id: quarantineId,
    sha256: item?.record.sha256 ?? null,
    detail,
  });

  // One binding for the set: the action, the count, and a digest of the sorted item versions.
  // Returns null for an absent item and "changed" for another version of an item.
  const bulkBinding = (action, entries, items) => {
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > 50) return null;
    for (const entry of entries) {
      const item = items.get(entry.quarantine_id);
      if (!item) return null;
      if (item.record.sha256 !== entry.expected_sha256 || item.record.updated_at !== entry.expected_updated_at) return "changed";
    }
    const versions = entries.map((entry) => [entry.quarantine_id, entry.expected_updated_at, entry.expected_sha256]).sort();
    return {
      action: `bulk_${action}`,
      quarantine_id: null,
      sha256: sha256(JSON.stringify(versions)).toString("hex"),
      detail: { count: entries.length },
    };
  };

  // Mirrors hardware_key_http.py _intake_binding: the document and its file digest.
  const intakeBinding = (action, documentId) => {
    const digest = intakeDigest(documentId);
    return digest === null ? null : { action, quarantine_id: null, sha256: digest, detail: { document_id: documentId } };
  };

  // Mirrors _intake_bulk_binding: one digest over each document and its file digest.
  const intakeBulkBinding = (action, entries) => {
    const versions = [...(entries ?? [])].sort((a, b) => a.document_id.localeCompare(b.document_id));
    if (versions.some((entry) => intakeDigest(entry.document_id) === null)) return null;
    if (versions.some((entry) => intakeDigest(entry.document_id) !== entry.expected_sha256)) return "intake_changed";
    return {
      action: `intake_bulk_${action}`,
      quarantine_id: null,
      sha256: sha256(JSON.stringify(versions.map((entry) => [entry.document_id, entry.expected_sha256]))).toString("hex"),
      detail: { count: versions.length },
    };
  };

  const cleanupDetail = (body) => ({
    scope: body.scope ?? "pending",
    reasons: body.reasons ?? null,
    older_than: body.older_than ?? null,
    expected_count: body.expected_count ?? null,
  });

  const decryptBinding = (credential, keyId) => ({
    action: "enable_decrypt", quarantine_id: null, sha256: null, detail: { credential, key_id: keyId },
  });

  // Stores the decrypt key and encrypts one item again, as the router does for new items.
  const enableDecrypt = (session, body, items) => {
    const keyId = sha256(Buffer.from(body.public_key, "base64")).toString("hex");
    const confirmed = confirm(session, body.step_up, decryptBinding(body.credential, keyId));
    if (!confirmed.ref) return confirmed;
    if (confirmed.ref !== body.credential) return fail(409, "hardware_key_binding_mismatch");
    const key = {
      credential: body.credential,
      credential_id: body.credential_id,
      key_id: keyId,
      encrypted_private_key: body.encrypted_private_key,
      created_at: new Date().toISOString(),
      algorithm: "RSA-OAEP-SHA256",
    };
    state.decryptKeys.push(key);
    const item = items.get(REWRAPPED_ITEM);
    const decrypted = path.join(HERE, "../fixtures", `${REWRAPPED_ITEM}.decrypted.json`);
    item.encrypted = JSON.parse(execFileSync("python3", [path.join(HERE, "rewrap.py"), decrypted, body.public_key], { encoding: "utf8" }));
    return { status: 201, body: { enabled: true, ...key } };
  };

  // What an item action binds besides the item and its SHA-256.
  const itemDetail = (action, body, reconcileAction) => {
    if (action === "reconcile") return { reconcile_action: reconcileAction, decision: body.decision ?? null };
    return action === "approve_masked" ? { masked_sha256: body.masked_sha256 ?? null } : {};
  };

  const requestedBinding = (body, items) => {
    if (body.action === "cleanup") return { action: "cleanup", quarantine_id: null, sha256: null, detail: cleanupDetail(body.cleanup ?? {}) };
    if (body.action === "enroll_key") return { action: "enroll_key", quarantine_id: null, sha256: null, detail: { credential_id: body.credential_id } };
    if (body.action === "remove_key") return { action: "remove_key", quarantine_id: null, sha256: null, detail: { credential: body.credential } };
    if (body.action === "enable_decrypt") return decryptBinding(body.credential, body.key_id);
    if (["intake_approve", "intake_reject", "intake_remove"].includes(body.action)) {
      const binding = intakeBinding(body.action, body.document_id);
      if (binding && binding.sha256 !== body.expected_sha256) return "intake_changed";
      return binding;
    }
    if (["intake_bulk_approve", "intake_bulk_remove"].includes(body.action)) {
      return intakeBulkBinding(body.action.slice("intake_bulk_".length), body.items);
    }
    if (["bulk_approve", "bulk_reject", "bulk_postpone"].includes(body.action)) {
      return bulkBinding(body.action.slice("bulk_".length), body.items, items);
    }
    const item = items.get(body.quarantine_id);
    if (!item) return null;
    if (item.record.sha256 !== body.expected_sha256) return "changed";
    return itemBinding(body.action, body.quarantine_id, item, itemDetail(body.action, body, body.reconcile_action));
  };

  const credentialsList = () => ({
    credentials: [...state.credentials.values()].map((entry) => ({
      credential: entry.ref,
      label: entry.label,
      created_at: entry.createdAt,
      last_used_at: null,
    })),
    hardware_key_mode: state.mode,
  });

  // /auth/console/* routes; body is the parsed JSON body (or {}).
  const handleConsole = (req, operation, body, items, adminAuthorized) => {
    if (!state.configured) return fail(404, "not_found");
    if (req.method === "GET" && operation === "mode") {
      const recipients = state.mode ? RECIPIENTS.map((key_id) => ({ key_id, attested: true })) : [];
      return { status: 200, body: { hardware_key_mode: state.mode, postpone_step_up: state.mode && state.postponeStepUp, recipients } };
    }
    if (operation === "login/options" && req.method === "POST") {
      return state.mode ? { status: 200, body: options("login", "{}", null) } : fail(409, "hardware_key_mode_off");
    }
    if (operation === "login" && req.method === "POST") {
      const entry = consume(body.challenge_id, "login", null);
      const stored = entry && verifyAssertion(entry.challenge, body.credential);
      if (!stored) return fail(401, "hardware_key_assertion_invalid");
      const token = `mrhk_${randomBytes(16).toString("hex")}.${randomBytes(32).toString("base64url")}`;
      state.sessions.set(token, stored.ref);
      return { status: 200, body: { token, expires_at: new Date(Date.now() + 900_000).toISOString(), credential: stored.ref } };
    }
    const session = sessionOf(req);
    if (state.mode && !session) return fail(401, "hardware_key_session_required");
    if (!state.mode && !adminAuthorized(req.method === "GET" ? "read" : "review")) return fail(401, "unauthorized");
    if (operation === "session" && req.method === "GET") {
      if (!state.mode) return fail(409, "hardware_key_mode_off");
      return { status: 200, body: { expires_at: new Date(Date.now() + 900_000).toISOString(), credential: state.sessions.get(session) } };
    }
    if (operation === "logout" && req.method === "POST") {
      state.sessions.delete(session);
      return { status: 200, body: { signed_out: true } };
    }
    if (operation === "step-up/options" && req.method === "POST") {
      const binding = requestedBinding(body, items);
      if (binding === "changed") return fail(409, "quarantine_review_changed");
      if (binding === "intake_changed") return fail(409, "intake_document_changed");
      if (!binding) return fail(404, body.action?.startsWith("intake_") ? "intake_document_not_found" : "quarantine_not_found");
      const only = body.action === "enable_decrypt" ? body.credential : null;
      return { status: 200, body: options("step_up", canonical(binding), session, only) };
    }
    if (operation === "decrypt-keys" && state.mode) {
      if (req.method === "GET") return { status: 200, body: { available: true, rp_id: RP_ID, algorithm: "RSA-OAEP-SHA256", keys: state.decryptKeys } };
      if (req.method === "POST") return enableDecrypt(session, body, items);
    }
    if (operation === "credentials" && req.method === "GET") return { status: 200, body: credentialsList() };
    if (operation === "exceptions" && req.method === "GET") return { status: 200, body: { exceptions: [] } };
    if (operation === "credentials/options" && req.method === "POST") {
      const challenge = randomBytes(32).toString("base64url");
      const id = randomBytes(16).toString("hex");
      state.challenges.set(id, { purpose: "register", binding: body.label, session, challenge });
      return {
        status: 200,
        body: {
          challenge_id: id,
          public_key: {
            rp: { name: "Memory Router", id: RP_ID },
            user: { id: Buffer.from("memory-router-quarantine-console").toString("base64url"), name: "quarantine-console", displayName: "quarantine-console" },
            challenge,
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            timeout: 60000,
            authenticatorSelection: { residentKey: "discouraged", userVerification: "required" },
            attestation: "none",
          },
        },
      };
    }
    if (operation === "credentials" && req.method === "POST") {
      const entry = consume(body.challenge_id, "register", session);
      if (!entry || entry.binding !== body.label) return fail(401, "hardware_key_challenge_invalid");
      const clientData = JSON.parse(Buffer.from(body.credential?.response?.clientDataJSON ?? "", "base64url").toString("utf8") || "{}");
      if (clientData.type !== "webauthn.create" || clientData.challenge !== entry.challenge || clientData.origin !== ORIGIN) {
        return fail(400, "hardware_key_registration_invalid");
      }
      if (state.mode) {
        const confirmed = confirm(session, body.step_up, {
          action: "enroll_key", quarantine_id: null, sha256: null, detail: { credential_id: body.credential.rawId },
        });
        if (!confirmed.ref) return confirmed;
      }
      const publicKey = createPublicKey({ key: Buffer.from(body.credential.response.publicKey, "base64url"), format: "der", type: "spki" });
      const ref = reference(body.credential.rawId);
      state.credentials.set(ref, { ref, id: body.credential.rawId, publicKey, signCount: 0, label: body.label, createdAt: new Date().toISOString() });
      return { status: 201, body: { enrolled: true, credential: ref, label: body.label, created_at: new Date().toISOString(), last_used_at: null } };
    }
    const removal = /^credentials\/([0-9a-f]{64})\/remove$/.exec(operation);
    if (removal && req.method === "POST") {
      if (state.mode) {
        const confirmed = confirm(session, body.step_up, {
          action: "remove_key", quarantine_id: null, sha256: null, detail: { credential: removal[1] },
        });
        if (!confirmed.ref) return confirmed;
      }
      if (!state.credentials.has(removal[1])) return fail(404, "hardware_key_not_found");
      if (state.credentials.size - 1 < 2) return fail(409, "hardware_key_minimum");
      state.credentials.delete(removal[1]);
      return { status: 200, body: { removed: true, credential: removal[1] } };
    }
    return fail(404, "not_found");
  };

  // Gate for /admin/quarantine/* while the mode is on: a session, and a bound step-up per action.
  const gateAdmin = (req, pathname, body, items) => {
    const session = sessionOf(req);
    if (!session) {
      return fail(401, "hardware_key_session_required", "hardware-key mode is on: sign in to the console with an enrolled security key");
    }
    if (req.method !== "POST") return null;
    if (pathname === "/admin/quarantine/cleanup") {
      if (body.dry_run !== false) return null;
      const result = confirm(session, body.step_up, { action: "cleanup", quarantine_id: null, sha256: null, detail: cleanupDetail(body) });
      return result.ref ? null : result;
    }
    const bulk = BULK_ACTION.exec(pathname);
    if (bulk && (bulk[1] !== "postpone" || state.postponeStepUp)) {
      const binding = bulkBinding(bulk[1], body.items, items);
      if (binding === "changed") return fail(409, "quarantine_review_changed");
      if (!binding) return fail(404, "quarantine_not_found");
      const result = confirm(session, body.step_up, binding);
      return result.ref ? null : result;
    }
    const set = INTAKE_BULK.exec(pathname);
    if (set) {
      const binding = intakeBulkBinding(set[1], body.items);
      if (binding === "intake_changed") return fail(409, "intake_document_changed");
      if (!binding) return fail(404, "intake_document_not_found");
      const result = confirm(session, body.step_up, binding);
      return result.ref ? null : result;
    }
    const intake = INTAKE_ACTION.exec(pathname);
    if (intake) {
      const binding = intakeBinding(`intake_${intake[2]}`, decodeURIComponent(intake[1]));
      if (!binding) return fail(404, "intake_document_not_found");
      const result = confirm(session, body.step_up, binding);
      return result.ref ? null : result;
    }
    const match = ITEM_ACTION.exec(pathname);
    if (!match || (match[2] === "postpone" && !state.postponeStepUp)) return null;
    const item = items.get(match[1]);
    const detail = itemDetail(match[2], body, body.action);
    const result = confirm(session, body.step_up, itemBinding(match[2], match[1], item, detail));
    return result.ref ? null : result;
  };

  // Test hook: configure the mode and seed credentials ({ id, publicKey: SPKI base64url }).
  const configure = (body) => {
    reset();
    state.configured = true;
    state.mode = body.mode === true;
    state.postponeStepUp = body.postpone_step_up === true;
    for (const seed of body.credentials ?? []) {
      const ref = reference(seed.id);
      state.credentials.set(ref, {
        ref,
        id: seed.id,
        publicKey: createPublicKey({ key: Buffer.from(seed.publicKey, "base64url"), format: "der", type: "spki" }),
        signCount: 0,
        label: seed.label ?? "seeded",
        createdAt: new Date().toISOString(),
      });
    }
  };

  const snapshot = () => ({
    mode: state.mode,
    confirmations: state.confirmations,
    credentials: credentialsList().credentials,
    sessions: state.sessions.size,
  });

  return {
    reset,
    configure,
    snapshot,
    handleConsole,
    gateAdmin,
    expireSessions: () => state.sessions.clear(),
    active: () => state.mode,
  };
}
