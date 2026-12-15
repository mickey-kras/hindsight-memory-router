import { AccessDeniedError } from "../shared/bank-access.js";
import { loadManagedConfig, loadValidatedManagedConfig } from "../shared/managed-config.js";
import { ensureFreshHumanSession } from "./human-refresh.js";
import { HumanLoginRequiredError, humanRouterUrl } from "./human-session.js";

/** The name of an agent or a bank in the namespace of a person, as the router accepts it. */
const NAME_PATTERN = /^[a-z0-9][a-z0-9._-]{0,47}$/;
const CODE_PATTERN = /^mre_[0-9a-f]{32}_[0-9a-f]{64}$/;
const SCOPE_PATTERN = /^[a-z][a-z.]{0,63}$/;
const RESPONSE_LIMIT = 1_048_576;
// With no scopes on `--bank`, an agent reads and writes memory. The router reports which of these the person can give.
const DEFAULT_SCOPES = ["bank.list", "memory.recall", "memory.reflect", "memory.retain"];
const AGENT_ACTIONS = ["code", "suspend", "resume", "revoke"];

export const OWNER_USAGE = [
  "usage: hindsight-coding-agents agents list",
  "       hindsight-coding-agents agents add <name> --bank <bank>[:scope,scope...] [--bank ...]",
  "       hindsight-coding-agents agents code|suspend|resume|revoke <name>",
  "       hindsight-coding-agents agents grants <name> --bank <bank>[:scope,scope...] [--bank ...]",
  "       hindsight-coding-agents banks add <name>",
  "Each command accepts --harness <harness> to select the login session.",
].join("\n");
const SIGN_IN =
  "No usable session of a person. Run `hindsight-coding-agents login <harness>`, then try again. If more than one harness has a human login, give `--harness <harness>`.";
const UNEXPECTED = "The router gave an answer that this command does not know.";
const NO_BANK =
  "A --bank value does not name one of your banks. Run `hindsight-coding-agents agents list` to see your banks.";
const TWO_BANKS =
  "A --bank value matches two of your banks. Give the full ID of the bank that you made, or put = before the ID of the other bank.";
const CODE_MESSAGES: Record<string, string> = {
  bank_exists: "A bank with this name exists. Use a different name.",
  grant_not_allowed:
    "You cannot give this bank or one of these scopes. Run `hindsight-coding-agents agents list` to see your banks and scopes.",
  invalid_request: "The router refused the request as not valid. Check the name, the banks and the scopes.",
  owner_quota: "You have the maximum number of agents or banks.",
  principal_exists: "An agent with this name exists. Use a different name.",
  principal_locked: "An admin suspended this agent. You cannot change it.",
  principal_not_active: "The agent is suspended or revoked. This action needs an active agent.",
  principal_state_conflict: "The present state of the agent does not allow this action.",
};

export interface OwnerIo {
  /** Standard output of the terminal. The only place that gets an enrolment code. */
  out: (line: string) => void;
  /** Failure messages. Fixed text only. */
  err: (line: string) => void;
}
export interface OwnerCommand {
  action: "list" | "add" | "code" | "suspend" | "resume" | "revoke" | "grants" | "bank";
  name?: string;
  banks: string[];
  harness?: string;
}
interface Grant {
  bank: string;
  scopes: string[];
}
interface Overview {
  owner: string;
  maxAgents: unknown;
  maxBanks: unknown;
  banks: Array<Grant & { owned: boolean }>;
}
interface Session {
  routerUrl: string;
  token: string;
}

/** An error with a fixed message that is safe to print. It never has text from the router or a credential. */
export class OwnerCommandError extends Error {}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new OwnerCommandError(UNEXPECTED);
  return value as Record<string, unknown>;
}

function list(value: unknown): unknown[] {
  if (!Array.isArray(value)) throw new OwnerCommandError(UNEXPECTED);
  return value;
}

/** Text from the router, limited to printable ASCII, so an answer cannot control the terminal. */
function shown(value: unknown): string {
  return String(value)
    .replace(/[^\x20-\x7e]/g, "?")
    .slice(0, 256);
}

/** Splits the arguments after the action into names and the values of `--bank` and `--harness`. */
function splitArguments(rest: string[]): { names: string[]; banks: string[]; harnesses: string[] } {
  const options: Record<string, string[]> = { "--bank": [], "--harness": [] };
  const names: string[] = [];
  let option: string | undefined;
  for (const arg of rest) {
    const target = option ? options[option] : names;
    if (!option && Object.hasOwn(options, arg)) option = arg;
    else if (arg.startsWith("-")) throw new OwnerCommandError(OWNER_USAGE);
    else {
      target.push(arg);
      option = undefined;
    }
  }
  if (option) throw new OwnerCommandError(OWNER_USAGE);
  return { names, banks: options["--bank"], harnesses: options["--harness"] };
}

function actionOf(group: string | undefined, verb: string | undefined): OwnerCommand["action"] {
  if (group === "banks" && verb === "add") return "bank";
  if (group === "agents" && verb && ["list", "add", "grants", ...AGENT_ACTIONS].includes(verb)) {
    return verb as OwnerCommand["action"];
  }
  throw new OwnerCommandError(OWNER_USAGE);
}

export function parseOwnerCommand(argv: string[]): OwnerCommand {
  const [group, verb, ...rest] = argv;
  const action = actionOf(group, verb);
  const { names, banks, harnesses } = splitArguments(rest);
  const granting = action === "add" || action === "grants";
  const hasBanks = banks.length > 0;
  if (harnesses.length > 1 || names.length !== (action === "list" ? 0 : 1) || granting !== hasBanks) {
    throw new OwnerCommandError(OWNER_USAGE);
  }
  if (names[0] !== undefined && !NAME_PATTERN.test(names[0])) {
    throw new OwnerCommandError("The name must match [a-z0-9][a-z0-9._-]{0,47}.");
  }
  return { action, name: names[0], banks, harness: harnesses[0] };
}

/** The router URL and the secure-storage entry of the login. A person passes the same harness name as to `login`. */
function loginTarget(
  harness: string | undefined,
  env: NodeJS.ProcessEnv,
): { routerUrl: string; credentialRef: string; harness: string } {
  let selected = harness ?? env.HINDSIGHT_MCP_HARNESS;
  if (!selected) {
    const human = Object.entries(loadValidatedManagedConfig(env).principals ?? {}).filter(([, value]) => value?.human);
    if (human.length === 1) selected = human[0][0];
  }
  const { config, principal, principalId } = loadManagedConfig(env, selected);
  if (!principal.human) throw new HumanLoginRequiredError();
  return {
    routerUrl: humanRouterUrl(config.routerUrl),
    credentialRef: principal.human.credentialRef,
    harness: principalId,
  };
}

async function bounded(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  chunks: Uint8Array[],
  size: number,
): Promise<string> {
  const { done, value } = await reader.read();
  if (done) return Buffer.concat(chunks).toString("utf8");
  if (size + value.length > RESPONSE_LIMIT) {
    await reader.cancel();
    throw new OwnerCommandError(UNEXPECTED);
  }
  chunks.push(value);
  return bounded(reader, chunks, size + value.length);
}

function failure(status: number, code: unknown, named: boolean): string {
  if (typeof code === "string" && Object.hasOwn(CODE_MESSAGES, code)) return CODE_MESSAGES[code];
  if (status === 401) return SIGN_IN;
  if (status === 404) {
    return named
      ? "The router has no agent of yours with this name, or owners are off on this router."
      : "Owners are off on this router, or you are not signed in as a person.";
  }
  if (status === 429) return "The router limits your requests. Try again later.";
  return `The router refused the request (HTTP ${status}).`;
}

/** One owner request. The session token of the person is the only credential. */
async function request(
  session: Session,
  method: string,
  path: string,
  body?: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  let response: Response;
  try {
    response = await fetch(`${session.routerUrl}/v1/owner${path}`, {
      method,
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
      headers: {
        Authorization: `Bearer ${session.token}`,
        Accept: "application/json",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    // The message of a fetch error can have the URL. Report a fixed text.
    throw new OwnerCommandError("The router did not answer. Try again.");
  }
  let data: unknown;
  try {
    data = response.body ? JSON.parse(await bounded(response.body.getReader(), [], 0)) : undefined;
  } catch {
    data = undefined;
  }
  if (!response.ok) {
    const code = typeof data === "object" && data !== null ? (data as { error?: unknown }).error : undefined;
    throw new OwnerCommandError(failure(response.status, code, path.startsWith("/agents/")));
  }
  return record(data);
}

function overviewOf(data: Record<string, unknown>): Overview {
  if (typeof data.owner !== "string") throw new OwnerCommandError(UNEXPECTED);
  return {
    owner: data.owner,
    maxAgents: data.max_agents,
    maxBanks: data.max_banks,
    banks: list(data.banks).map((item) => {
      const bank = record(item);
      if (typeof bank.bank !== "string") throw new OwnerCommandError(UNEXPECTED);
      return {
        bank: bank.bank,
        scopes: list(bank.scopes).filter((scope) => typeof scope === "string"),
        owned: bank.owned === true,
      };
    }),
  };
}

/**
 * Turns `--bank` values into grants. A bank ID can have a colon, so the banks of the person decide where
 * the scopes start. A short name selects a bank that the person made. When a short name is also the ID of
 * a different bank, the command refuses the value. `=` before a value selects only the bank with that ID.
 */
export function grantsFor(values: string[], overview: Overview): Grant[] {
  const available = new Map(overview.banks.map((bank) => [bank.bank, bank.scopes]));
  const resolve = (bank: string): string | undefined => {
    const candidates = bank.startsWith("=") ? [bank.slice(1)] : [bank, `${overview.owner}:${bank}`];
    const [match, second] = candidates.filter((candidate) => available.has(candidate));
    if (second !== undefined) throw new OwnerCommandError(TWO_BANKS);
    return match;
  };
  const grants = values.map((value) => {
    const cut = value.lastIndexOf(":");
    const whole = resolve(value);
    const bank = whole ?? (cut > 0 ? resolve(value.slice(0, cut)) : undefined);
    if (!bank) throw new OwnerCommandError(NO_BANK);
    const scopes = whole
      ? DEFAULT_SCOPES.filter((scope) => available.get(bank)?.includes(scope))
      : [...new Set(value.slice(cut + 1).split(","))];
    if (scopes.length === 0 || scopes.some((scope) => !SCOPE_PATTERN.test(scope))) {
      throw new OwnerCommandError(
        whole
          ? "You cannot give read or write scopes for this bank. Give the scopes: --bank <bank>:scope,scope."
          : "The scopes of a --bank value are not valid. Use --bank <bank>:scope,scope.",
      );
    }
    return { bank, scopes };
  });
  if (new Set(grants.map((grant) => grant.bank)).size !== grants.length) {
    throw new OwnerCommandError("Give each bank one time.");
  }
  return grants;
}

function grantText(value: unknown): string {
  const grants = list(value).map((item) => {
    const grant = record(item);
    return `${shown(grant.bank)} [${list(grant.scopes).map(shown).join(", ")}]`;
  });
  return grants.length ? grants.join("; ") : "none";
}

async function showList(session: Session, out: OwnerIo["out"]): Promise<void> {
  const [summary, agents] = await Promise.all([request(session, "GET", ""), request(session, "GET", "/agents")]);
  const overview = overviewOf(summary);
  const items = list(agents.items).map(record);
  out(`Owner: ${shown(overview.owner)}`);
  out(`Agents (maximum ${shown(overview.maxAgents)}):`);
  if (items.length === 0) out("  none");
  for (const agent of items) {
    const locked = agent.locked === true ? " (locked by an admin)" : "";
    out(`  ${shown(agent.name)}  ${shown(agent.state)}${locked}  grants: ${grantText(agent.grants)}`);
  }
  out(`Banks (maximum ${shown(overview.maxBanks)} of your own):`);
  if (overview.banks.length === 0) out("  none");
  for (const bank of overview.banks) {
    out(`  ${shown(bank.bank)}  ${bank.owned ? "yours" : "granted"}  scopes: ${bank.scopes.map(shown).join(", ")}`);
  }
}

/** Prints a one-time enrolment code. Only `out` gets it. */
function showCode(answer: Record<string, unknown>, routerUrl: string, out: OwnerIo["out"]): void {
  const code = answer.enrolment_code;
  if (typeof code !== "string" || !CODE_PATTERN.test(code)) throw new OwnerCommandError(UNEXPECTED);
  const expires = answer.expires_at_ms;
  const until =
    typeof expires === "number" && Number.isSafeInteger(expires) && Math.abs(expires) < 8.64e15
      ? new Date(expires).toISOString()
      : "a time that the router did not give";
  out(`Agent ${shown(answer.principal_id)}: one-time enrolment code, valid until ${until}:`);
  out(code);
  out(`On the agent host, run: memory-router-enrol --router ${routerUrl} --token-file <path>`);
  out("Give the code on standard input. A new code replaces each earlier code and key of the agent.");
}

async function execute(command: OwnerCommand, session: Session, out: OwnerIo["out"]): Promise<void> {
  const { action, name = "" } = command;
  if (action === "list") return showList(session, out);
  if (action === "bank") {
    const answer = await request(session, "POST", "/banks", { name });
    out(`Bank ${shown(answer.bank)} is ready. Give it to an agent with --bank ${shown(answer.bank)}.`);
    return;
  }
  if (action === "add" || action === "grants") {
    const grants = grantsFor(command.banks, overviewOf(await request(session, "GET", "")));
    if (action === "add") {
      showCode(await request(session, "POST", "/agents", { name, grants }), session.routerUrl, out);
      return;
    }
    const answer = await request(session, "PUT", `/agents/${name}/grants`, { grants });
    out(`Agent ${shown(answer.principal_id)} grants: ${grantText(answer.grants)}`);
    return;
  }
  const answer = await request(session, "POST", `/agents/${name}/${action}`);
  if (action === "code") showCode(answer, session.routerUrl, out);
  else out(`Agent ${shown(answer.principal_id)} is ${shown(answer.state)}.`);
}

/** `hindsight-coding-agents agents ...` and `banks ...`: a person manages their own agents and banks. */
export async function runOwnerCommand(
  argv: string[],
  io: OwnerIo,
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  if (argv.length === 1) {
    io.out(OWNER_USAGE);
    return 0;
  }
  let command: OwnerCommand;
  try {
    command = parseOwnerCommand(argv);
  } catch (error) {
    io.err((error as Error).message);
    return 1;
  }
  let target: ReturnType<typeof loginTarget>;
  try {
    target = loginTarget(command.harness, env);
  } catch {
    io.err(SIGN_IN);
    return 1;
  }
  let session: Session;
  try {
    // The same read and renewal as each memory request of the harness.
    const { token } = await ensureFreshHumanSession(target.routerUrl, target.credentialRef, target.harness);
    session = { routerUrl: target.routerUrl, token };
  } catch (error) {
    io.err(error instanceof AccessDeniedError ? SIGN_IN : "The router did not renew the session. Try again.");
    return 1;
  }
  try {
    await execute(command, session, io.out);
    return 0;
  } catch (error) {
    io.err(error instanceof OwnerCommandError ? error.message : "The command failed.");
    return 1;
  }
}
