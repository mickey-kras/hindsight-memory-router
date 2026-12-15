// Client of the owner routes (/v1/owner): what a signed-in person does for their own
// agents, banks, and quarantine. The router decides the access; this file adds none.

import { sendJson } from "./http";
import type { PersonSession } from "./personLogin";
import type { EnrolmentCode, QuarantineItemSummary } from "./types";

export interface OwnerGrant {
  bank: string;
  scopes: string[];
}

export interface OwnerBank {
  bank: string;
  // The scopes that the person can give to an agent for this bank.
  scopes: string[];
  owned: boolean;
  created_at_ms: number | null;
}

export interface OwnerOverview {
  owner: string;
  max_agents: number;
  max_banks: number;
  banks: OwnerBank[];
}

export interface OwnedAgent {
  principal_id: string;
  name: string;
  state: "pending" | "active" | "suspended" | "revoked";
  // True when an admin suspended the agent. The person then cannot change it.
  locked: boolean;
  grants: OwnerGrant[];
  code_expires_at_ms: number | null;
}

export type OwnedAgentAction = "code" | "suspend" | "resume" | "revoke";
export type OwnerDecision = "reject" | "postpone";

function bearer(session: PersonSession): string {
  return `Bearer ${session.token}`;
}

function post(body: unknown): RequestInit {
  return { method: "POST", body: JSON.stringify(body) };
}

export function ownerOverview(session: PersonSession): Promise<OwnerOverview> {
  return sendJson<OwnerOverview>("/v1/owner", bearer(session));
}

export async function ownedAgents(session: PersonSession): Promise<OwnedAgent[]> {
  return (await sendJson<{ items: OwnedAgent[] }>("/v1/owner/agents", bearer(session))).items;
}

export function createOwnedBank(session: PersonSession, name: string): Promise<{ bank: string }> {
  return sendJson<{ bank: string }>("/v1/owner/banks", bearer(session), post({ name }));
}

export function createOwnedAgent(session: PersonSession, name: string, grants: OwnerGrant[]): Promise<EnrolmentCode> {
  return sendJson<EnrolmentCode>("/v1/owner/agents", bearer(session), post({ name, grants }));
}

// `code` answers with a new enrolment code; each other action answers with the new state.
export function changeOwnedAgent(session: PersonSession, name: string, action: OwnedAgentAction): Promise<Partial<EnrolmentCode>> {
  return sendJson<Partial<EnrolmentCode>>(`/v1/owner/agents/${encodeURIComponent(name)}/${action}`, bearer(session), post({}));
}

export interface OwnerQueuePage {
  items: QuarantineItemSummary[];
  // The number of items in each page together.
  total: number;
}

// One page of the queue, oldest first. `offset` is the number of items that the page already has.
export function ownerQueue(session: PersonSession, offset = 0): Promise<OwnerQueuePage> {
  return sendJson<OwnerQueuePage>(`/v1/owner/quarantine/queue?offset=${offset}`, bearer(session));
}

// The digest makes the router refuse the decision if the item changed after the page read it.
export function decideOwnerItem(session: PersonSession, item: QuarantineItemSummary, decision: OwnerDecision): Promise<unknown> {
  const path = `/v1/owner/quarantine/items/${encodeURIComponent(item.quarantine_id)}/${decision}`;
  return sendJson<unknown>(path, bearer(session), post({ expected_sha256: item.sha256 }));
}
