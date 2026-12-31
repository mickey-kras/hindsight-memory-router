// Friendly names for writer ids. The result only reads better than the id: two
// different ids never give the same name and detail, and an id that does not
// follow the pattern stays as it is.

export type AgentFamily = "claude" | "codex" | "other";

export interface AgentName {
  readonly family: AgentFamily;
  readonly name: string;
  // The rest of the id, for example the machine: "Studio · Windows".
  readonly detail: string | null;
}

// Longest prefix first: "claude-code" is a product, not a machine named "code".
const PRODUCTS: ReadonlyArray<{ readonly prefix: string; readonly name: string; readonly family: AgentFamily }> = [
  { prefix: "claude-code", name: "Claude Code", family: "claude" },
  { prefix: "claude", name: "Claude", family: "claude" },
  { prefix: "codex", name: "Codex", family: "codex" },
];

// Only this form converts without loss. Capitals, spaces, other separators and
// look-alike letters keep the raw id.
const PLAIN_ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

function word(part: string): string {
  return part === "macos" ? "macOS" : part.charAt(0).toUpperCase() + part.slice(1);
}

export function agentName(writerId: string): AgentName {
  if (PLAIN_ID.test(writerId)) {
    for (const { prefix, name, family } of PRODUCTS) {
      if (writerId === prefix) return { family, name, detail: null };
      if (writerId.startsWith(`${prefix}-`)) {
        return { family, name, detail: writerId.slice(prefix.length + 1).split("-").map(word).join(" · ") };
      }
    }
  }
  return { family: "other", name: writerId, detail: null };
}
