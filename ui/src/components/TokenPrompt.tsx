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
      className="flex flex-wrap items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-400"
    >
      <span className="basis-full">{PURPOSE[scope]}</span>
      <input
        type="password"
        autoComplete="off"
        value={value}
        onChange={(event) => setValue(event.target.value)}
        aria-label={`${scope} token`}
        placeholder={`MEMORY_ROUTER_ADMIN_${scope.toUpperCase()}_TOKEN`}
        className="min-w-0 flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-2 py-1.5 text-xs outline-none focus:border-sky-500"
      />
      <button
        type="submit"
        disabled={!value.trim()}
        className="rounded-lg border border-zinc-600 px-3 py-1.5 font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
      >
        Use {scope} token
      </button>
    </form>
  );
}
