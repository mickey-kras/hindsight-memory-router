import { Asterisk, Bot, SquareTerminal, type LucideIcon } from "lucide-react";
import type { AgentFamily } from "../lib/agentName";

// Neutral placeholders from lucide, not the logos of the products.
const ICON: Record<AgentFamily, LucideIcon> = { claude: Asterisk, codex: SquareTerminal, other: Bot };

// Decorative: the name next to it carries the meaning.
export function AgentIcon({ family }: Readonly<{ family: AgentFamily }>) {
  const Icon = ICON[family];
  return <Icon aria-hidden="true" data-agent={family} className="size-4 shrink-0 text-muted" />;
}
