import { describe, expect, it } from "vitest";
import { agentName } from "../../src/lib/agentName";

describe("agentName", () => {
  it.each([
    ["codex", "codex", "Codex", null],
    ["codex-studio", "codex", "Codex", "Studio"],
    ["claude", "claude", "Claude", null],
    ["claude-code", "claude", "Claude Code", null],
    ["claude-code-laptop-macos", "claude", "Claude Code", "Laptop · macOS"],
    ["claude-studio-windows", "claude", "Claude", "Studio · Windows"],
    ["claude-studio-ubuntu", "claude", "Claude", "Studio · Ubuntu"],
  ])("names %s", (id, family, name, detail) => {
    expect(agentName(id)).toEqual({ family, name, detail });
  });

  it.each(["alice", "claudette", "codexx", "Claude Code", "Claude-code", "claude_code", "claude--code", "claude-", "сlaude", "my-codex", ""])(
    "keeps the raw id %j",
    (id) => {
      expect(agentName(id)).toEqual({ family: "other", name: id, detail: null });
    },
  );

  it("never gives two ids the same family, name and detail", () => {
    const ids = ["claude", "claude-code", "claude-codes", "claude-code-code", "claude-co-de", "claude-a-b", "claude-ab", "Claude", "Claude Code", "codex", "codex-code", "claude-macos", "claude-mac-os"];
    expect(new Set(ids.map((id) => JSON.stringify(agentName(id)))).size).toBe(ids.length);
  });
});
