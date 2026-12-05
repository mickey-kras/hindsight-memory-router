import { useState } from "react";

interface Props {
  readonly scope: "review" | "cleanup";
  readonly onSubmit: (token: string) => void;
}

const PURPOSE = {
  review: "Approve, reject, postpone, and decrypt with the review agent need the review token.",
  cleanup: "Cleanup needs the cleanup token.",
} as const;

// Asks for an optional admin token at the point an action needs it.
export function TokenPrompt({ scope, onSubmit }: Props) {
  const [value, setValue] = useState("");
  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (value.trim()) onSubmit(value.trim());
  };
  return (
    <form
      onSubmit={submit}
      data-testid={`token-prompt-${scope}`}
      className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-card px-3 py-2 text-xs text-muted"
    >
      <span className="basis-full">{PURPOSE[scope]}</span>
      <input
        type="password"
        autoComplete="off"
        value={value}
        onChange={(event) => setValue(event.target.value)}
        aria-label={`${scope} token`}
        placeholder={`MEMORY_ROUTER_ADMIN_${scope.toUpperCase()}_TOKEN`}
        className="min-w-0 flex-1 rounded-lg border border-line bg-page px-2.5 py-1.5 text-xs text-fg outline-none focus:border-brand"
      />
      <button
        type="submit"
        disabled={!value.trim()}
        className="rounded-lg border border-line px-3 py-1.5 font-medium text-fg hover:bg-raised disabled:opacity-45"
      >
        Use {scope} token
      </button>
    </form>
  );
}
