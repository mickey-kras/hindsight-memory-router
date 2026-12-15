import { useEffect, useState } from "react";
import { LogIn } from "lucide-react";
import { ApiError } from "../lib/http";
import { beginPersonLogin, personLoginOn } from "../lib/personLogin";
import { Banner } from "./Banner";
import { Button } from "./ui";

interface Props {
  // The message of a sign-in that did not complete on this load of the page.
  readonly error?: string | null;
  // Leaves the page for the identity provider. A test gives its own function.
  readonly navigate?: (url: string) => void;
}

// The sign-in of a person. It shows nothing unless the router has this login on.
export function PersonSignIn({ error = null, navigate = (url) => globalThis.location.assign(url) }: Props) {
  const [on, setOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void personLoginOn().then((value) => {
      if (active) setOn(value);
    });
    return () => {
      active = false;
    };
  }, []);

  if (!on) return null;

  const signIn = async () => {
    setBusy(true);
    setFailure(null);
    try {
      navigate(await beginPersonLogin());
    } catch (err) {
      setFailure(err instanceof ApiError ? `${err.code}: ${err.message}` : "the sign-in did not start");
      setBusy(false);
    }
  };

  const message = failure ?? error;
  return (
    <div className="flex flex-col gap-3 border-t border-line pt-4" data-testid="person-sign-in">
      <p className="text-sm text-muted">Manage your own agents, banks, and quarantine with your account.</p>
      {message && <Banner kind="error" text={message} />}
      <Button icon={LogIn} disabled={busy} className="py-2.5" data-testid="person-sign-in-button" onClick={() => void signIn()}>
        {busy ? "Waiting..." : "Sign in with your account"}
      </Button>
    </div>
  );
}
