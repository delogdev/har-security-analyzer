# 🛡️ HAR Security Analyzer

Turn a browser **HAR** (HTTP Archive) export into a **security & privacy review** — right in your browser. Drop in a `.har` file and get a graded report of leaked secrets, missing security headers, insecure cookies, third-party trackers, PII sent off-site, and mixed content.

> **Nothing is uploaded.** The file is parsed 100% client-side. There is no backend, no analytics, and no network requests — which is exactly the point: HAR files routinely contain live tokens, cookies, and passwords, so they should never be pasted into an online tool you don't control.

**[▶ Live demo](#deploy-to-github-pages)** · No install, no build step, no dependencies.

---

## Why this exists

Every existing HAR viewer shows you a **performance waterfall**. None of them answer the questions a QA or security engineer actually has:

- Did we just leak an API key or session token in a URL?
- Are our security headers (CSP, HSTS, …) actually present in production?
- Which third parties is our app quietly talking to, and are we sending them user data?
- Are any requests still going out over plain HTTP?

This tool answers those in one drag-and-drop.

## What it detects

| Category | Checks |
|----------|--------|
| **Secret leaks** | JWTs, AWS keys, Google API keys, GitHub / Slack tokens, Stripe live keys, private keys, and credential-like query/body params (`token`, `api_key`, `password`, …) |
| **Headers** | Missing `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` on the main document |
| **Cookies** | `Set-Cookie` missing `Secure` / `HttpOnly` / `SameSite` |
| **Privacy** | Third-party / tracker inventory; PII (e.g. email addresses) sent to third-party domains |
| **Transport** | Plaintext HTTP requests / mixed content |
| **Performance** | Slowest requests, largest responses, failed requests |

Findings are ranked **Critical → Info**, filterable by severity, and searchable. Secrets are **masked by default** so the report is safe to screenshot; toggle to reveal.

## Usage

1. Open your browser DevTools (<kbd>F12</kbd>) → **Network** tab.
2. Reload and reproduce the flow you want to audit.
3. Right-click any request → **Save all as HAR**.
4. Open this app and drop the `.har` file in (or paste its contents).

Want to try it first? Drop the included [`sample.har`](sample.har) — it's crafted to trigger every detector.

## Run locally

It's plain HTML/CSS/JS with no build step:

```bash
# Option A: just open it
#   open index.html in your browser

# Option B: serve the folder (recommended)
python -m http.server 8000
# then visit http://localhost:8000
```

## Deploy to GitHub Pages

The app is fully static and uses **relative paths**, so it works from any subpath:

1. Push this folder to a GitHub repo (with `index.html` at the root you want to serve).
2. Repo → **Settings → Pages**.
3. **Build and deployment → Source →** *Deploy from a branch*.
4. Pick your branch (e.g. `main`) and folder **`/ (root)`**, then **Save**.
5. Your site goes live at `https://<username>.github.io/<repo>/`.

No Actions workflow or bundler required.

## Project layout

| File | Purpose |
|------|---------|
| `index.html` | Markup and layout |
| `style.css` | Styling (clean, light/dark aware) |
| `app.js` | HAR parsing + all audit detectors + rendering |
| `sample.har` | Demo file that exercises every detector |

## Testing

The audit logic in `app.js` is exported under Node (the DOM wiring only runs in a browser), so it can be unit-tested headlessly. A minimal example:

```js
const { audit } = require("./app.js");
const har = require("./sample.har");
const result = audit(har.log);
console.log(result.findings.length, "findings");
```

## Limitations

This is a **heuristic** tool — it flags *likely* issues, not proof. In particular:

- Secret patterns favor precision, but false positives/negatives are possible.
- First-party detection uses a simple registrable-domain heuristic (handles common multi-part TLDs like `co.uk`, but isn't a full Public Suffix List).
- Header checks target the main HTML document, not every response.

Always review findings in context. Contributions to sharpen the detectors are welcome.

## Contributing

Detectors live in clearly-labeled config arrays at the top of `app.js`
(`SECRET_PATTERNS`, `SENSITIVE_PARAM_NAMES`, `SECURITY_HEADERS`, `TRACKERS`, `PII`).
Adding a new pattern is usually a one-line PR. Issues and PRs welcome.

## License

[MIT](LICENSE)
