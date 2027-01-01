# Memory Router UI

[Documentation](../docs/README.md) | [Repository](../README.md)

This is the quarantine review console for hindsight-memory-router.
It is a static export with no backend.

The console has a dark theme and a light theme. Dark is the default.
The theme switch is in the sidebar, in the More menu on a phone, and on the sign-in screen.
The console keeps the choice in localStorage (`mr-theme`). The choice holds no secret.

- Same-origin with the router: nginx serves the static files and proxies `/admin`, `/health`, `/version` to the router. No CORS, no router changes.
- Admin tokens live in sessionStorage only. Decryption is local (WebCrypto, RSA-OAEP-SHA-256 + AES-256-GCM, RFC 8785 canonical JSON).
  The console imports the decryption key as a non-extractable CryptoKey. The key never leaves the tab.

## Package

The release automation publishes `@mickey-kras/memory-router-ui` to public npm with
provenance. The package contains the built `dist/`, metadata, README and license.
It is a static application. It contains no Node server.

After the [first-publication setup](../docs/RELEASING.md#npm-first-publication):

```bash
npm install --ignore-scripts @mickey-kras/memory-router-ui@<version>
# Serve node_modules/@mickey-kras/memory-router-ui/dist/ with your static host.

# Or download and extract without installing dependencies:
npm pack @mickey-kras/memory-router-ui@<version> --ignore-scripts
mkdir ui-static
tar -xzf mickey-kras-memory-router-ui-<version>.tgz -C ui-static
python3 -m http.server 8080 --bind 127.0.0.1 --directory ui-static/package/dist
```

The Python command is a local preview. Production hosting must have HTTPS and the
security headers below. Configure the router URL and allowed origin as described
under **Embedding**.

The npm tarball has the same bytes as the signed GitHub release asset. Download its `.sigstore.json` bundle from the same release.
Examine the tarball:

```bash
cosign verify-blob --bundle mickey-kras-memory-router-ui-<version>.tgz.sigstore.json \
  --certificate-identity 'https://github.com/mickey-kras/hindsight-memory-router/.github/workflows/publish.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  mickey-kras-memory-router-ui-<version>.tgz
```

The former unscoped package and asset `memory-router-ui-<version>.tgz` becomes
`@mickey-kras/memory-router-ui` / `mickey-kras-memory-router-ui-<version>.tgz`.
Update download scripts.
Update installed paths.
Older releases keep their original names.

### Embedding

Default is same-origin (the nginx deployment below) and has no configuration.
A host product can inject configuration before the app script loads:

```html
<script src="/memory-router-ui.config.js"></script>
```

```js
// memory-router-ui.config.js
window.__MEMORY_ROUTER_UI_CONFIG__ = {
  baseUrl: "https://router.internal.example", // opt-in; default is same-origin
  productName: "Acme Memory",                 // opt-in header title
  theme: { accent: "#38bdf8" },               // opt-in hex overrides: accent, background, foreground
  chrome: { header: true, branding: false },  // opt-in embedding flags (default: both true)
};
```

The documented CSP is `script-src 'self'`.
Serve configuration as an external file as shown above.
Alternatively, pin an inline snippet with a CSP hash.
Without that hash, CSP blocks an inline `<script>`.

- `baseUrl`: absolute http(s) URL without credentials, query, or fragment.
  Cross-origin use puts CORS and the admin session boundary on the host. The
  router does not change.
- `theme`: hex-color overrides mapped to CSS variables (`accent` to
  `--mr-accent`, `background` to `--mr-bg`, `foreground` to `--mr-fg`).
- `chrome`: `header: false` hides the product name and the Refresh control.
  The host renders its own chrome and must connect queue actions.
  `branding: false` hides only the product name.

Unknown keys and malformed values fail closed at startup. In the default
`auth: "token"` mode, admin tokens live in sessionStorage only.

### Authenticated host and compact layout

```js
window.__MEMORY_ROUTER_UI_CONFIG__ = {
  auth: "host",
  baseUrl: "https://console.example/router", // must match the page origin
  chrome: { embed: true },
};
```

`auth: "host"` skips Connect and never accesses `mr-admin-tokens`.
Requests use the host session, send no UI-generated bearer header, and reject redirects.
Omit `baseUrl` for the page origin without a path prefix.
Startup rejects cross-origin host mode.
A 401 clears the displayed queue, item and cleanup state.

Sign in through the host.
Select Refresh.
Errors never fall back to stored admin tokens.

The host or proxy must:

- Authenticate each request.
  Authorize each action before you inject the existing router read, review or cleanup bearer credential.
  A read-only operator must not gain review or cleanup access.
- Protect cookie-authenticated mutations against CSRF, for example by validating
  the exact trusted Origin and rejecting missing, opaque or foreign origins. A
  different established CSRF mechanism with the same effect is also valid. Same-origin UI config is
  not CSRF protection.
- Keep router credentials server-side.
  Strip browser-supplied Authorization.
  Do not return credentials in errors.
  Do not disable the scope checks of the router.

This package adds no router cookie authentication or new token type. Deploy it
behind that boundary. The standalone nginx example below does not give it.

### Hardware-key console mode

In `auth: "token"` mode, the console asks `GET /auth/console/mode` at startup.
When the router reports the [hardware-key console mode](../docs/security/hardware-key-console.md), the console shows a security key sign-in in place of the token form.
The console shows no sign-in form before the router answers.
If the request fails, the console keeps the session and shows **Try again**.
Only a `404` response means that the router has no hardware-key mode.

The console keeps the short session token in sessionStorage only.
Each review action asks for a PIN and a touch on the key.
A bulk approve or a bulk reject asks one time for each 50 items.
A scan with the current rules does not ask.

**Security keys** can [enable decryption](../docs/security/hardware-key-console.md#decrypt-with-a-security-key-in-the-browser) for a key.
That key then decrypts in the browser the items that the router quarantines from that time.

The console shows the time that remains in the session.
When the session ends, the console asks for the security key again and keeps the open item and the imported decryption key.
Host mode does not support hardware-key mode, because the router refuses injected admin tokens in this mode.
The proxy must forward `/auth/console/` to the router.

`chrome.embed: true` removes the sidebar, the phone tab bar and the product name.
It shows one navigation row with Review, Documents, Clean up and Access.
It keeps Refresh and review actions.
Token mode also keeps Disconnect.
This setting works independently of `auth` and overrides `chrome.header: false` for the action toolbar.
Without embed, the header and branding behavior does not change.

### Sign-in of a person

In `auth: "token"` mode, the console also asks `GET /auth/human/mode` at startup.
The router can have the [login of a person in the console](../docs/security/authentication.md#login-of-a-person-in-the-console) on.
The console then shows a sign-in button below the token form or the security key.
The button sends the person to the identity provider of the deployment. The console has no code for a specific provider.

After the sign-in, the person sees only their own agents, banks, and quarantine items.
The person can add a bank or an agent, and can suspend, resume, or revoke an agent.
The person can reject or postpone a quarantine item. The console does not show the content of an item to a person.
In hardware-key mode, the person sees the items, and only an admin decides them.

The console keeps the session token only in the memory of the page. A reload ends the session.
The session also ends after a maximum of one hour.
An embedded console and host mode do not show the button.
The proxy must forward `/auth/human/` and `/v1/owner` to the router.
The address of the console must be in `console_redirect_uris` of the router, character for character.

### Version and crypto contract

The package semver follows the contract of the router admin API that the package uses.
Increase the minor version when that contract grows.
Increase the patch version for UI-only fixes.
The console uses `/version` and `/admin/quarantine/*` endpoints.

| UI package | Router admin API | Consumed contract |
| --- | --- | --- |
| 0.2.x | main after #278, #280 and #281 (the first router release with them) | per-bank queue and stats filters, reconcile actions, provider-versioned envelope metadata |
| 0.1.x | 0.1.x releases | internal only, never published |

The console also uses these parts of the admin API:

- `POST /admin/quarantine/bulk/approve` and `POST /admin/quarantine/bulk/reject`, for a selection of 1 to 50 items.
- `POST /admin/quarantine/items/{quarantine_id}/reevaluate`, for a scan with the current rules.
- The `reevaluation` record of each item and the `warnings` object of the statistics.

A router without these parts does not support bulk approve, bulk reject, or the scan.
Refer to [Quarantine review](../docs/operations/quarantine-review.md) for the console procedures.

Decryption supports only RSA-OAEP-SHA256 key wrap.
The console rejects envelopes with a `provider` block before any key unwrap.
This matches the router's `decrypt_envelope` behavior.
Provider-wrapped envelopes must have the same review-tool provider.

## Develop

```bash
python3 -m pip install -r ../requirements.txt
npm ci
npm run fixtures                    # disposable local crypto fixtures
node tests/e2e/mockRouter.mjs 8899   # mock router with golden fixtures
npm run dev                          # vite proxies /admin to the mock
```

## Test

```bash
npm run test        # unit + crypto conformance against router-generated fixtures
npm run build
npm run test:e2e    # playwright, laptop + phone viewports, real envelopes via mock
npm run screenshots # fixture data, laptop + phone, dark + light, into screenshots/
```

Tests generate disposable fixtures in `tests/fixtures/` with the router's own
`memory_router/envelope.py`. Regenerate them manually after envelope-format changes:

```bash
python3 ui/tests/gen_fixtures.py
```

## Deploy

Serve `dist/` with nginx and proxy the admin API:

```nginx
server {
    listen 8080;
    root /usr/share/nginx/html;
    add_header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' http://127.0.0.1:8765; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'" always;
    add_header Referrer-Policy no-referrer always;
    location /admin/  { proxy_pass http://memory-router:8890; }
    location /auth/console/ { proxy_pass http://memory-router:8890; }
    location /auth/human/ { proxy_pass http://memory-router:8890; }
    location /v1/owner { proxy_pass http://memory-router:8890; }
    location = /health { proxy_pass http://memory-router:8890; }
    location /health/ { proxy_pass http://memory-router:8890; }
    location /version { proxy_pass http://memory-router:8890; }
}
```

Expose the console only through a trusted private network.
Cleanup and review actions must have their scoped tokens.
Read-only use works with the read token alone.



## Static analysis

Run `npm run lint --prefix ui` for type-aware ESLint checks.

`npm run build` does the type check with the TypeScript 7 compiler from the `typescript7` package.
The script gives the path of that compiler, because a TypeScript 6 package also installs a `tsc` command.
TypeScript 7.0 has no programmatic API, and typescript-eslint needs that API.
Thus, the `typescript` package name points to `@typescript/typescript6`, which supplies the TypeScript 6 API to ESLint.
Remove the TypeScript 6 package when typescript-eslint accepts TypeScript 7.

CI runs the checks before the UI tests and build.

SonarQube analyzes the router and `ui/src`.
CI exports reports from Ruff, mypy, ESLint, and UI coverage.
The Sonar job checks the source revision and CI run before it imports each artifact.

UI coverage includes all UI source files.
Uncovered components remain visible.
Rerun all CI jobs if analyzer artifacts are missing after a partial retry.
