---
name: bbhunt-spa-api
description: "Recover a SPA's full backend API surface (paths, methods, parameters, responses, permission tree) from JS bundles plus scripted runtime capture, then test it for broken access control. Includes working harvest/preload/Puppeteer scripts. Use when a target is a SPA, admin console, or JS-heavy app and the endpoint list from manual grepping is incomplete. For authorized security testing only."
agent_created: true
---

# SPA hidden API discovery — unified methodology

> **Methodology skill.** Merged from 2 upstream skills across cbh, hunting. Payloads, wordlists and supporting data are in `references/`.

## Unified upstream methodology (deduplicated)

### Discovery and hunting method
### A. Discovery checklist — concrete artifacts, endpoints, patterns, tools to look for

- **Why this play works (Breach Authority 2026):** a SPA ships the browser a map of its entire API surface — routes, base URLs, versioned paths, parameter names, and auth logic. An unauthenticated visitor loading the login page can receive as much API information as an authenticated user exploring every feature; hiding a feature in the UI does not hide its address in the code.
- **Collect bundles across application states:** anonymous, standard user, and admin; include pre-redirect scripts, lazy-loaded modules, and historical URLs. Compare staging-to-production where in scope — admin paths, legacy versions, internal tooling, mobile-only routes, and feature-flagged previews commonly hide there.
- **Bundle inventory:** hashed chunks (`main.<hash>.js`, `[n].<hash>.js`), framework manifests (`_buildManifest.js`, `__NEXT_DATA__`, `asset-manifest.json`), `createServerReference(...)` for Next.js Server Actions, and public env prefixes `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_`.
- **Extraction commands:** `curl -s target.com | grep -oE 'src="[^"]+\.js"'` to list scripts; then `curl -s <bundle> | grep -oE '"(/api/|/v[0-9]+/)[a-zA-Z0-9_/{}.-]+"' | sort -u`. Look for `/admin/`, `/internal/`, `/v2/`, `/payments/refund`, `/feature-flags` in the output.
- **Source maps:** always check `<bundle>.map` and `//# sourceMappingURL=` — original source, comments, and internal folder paths make route/role discovery far easier.
- **Auth/role logic markers:** `role === "admin"`, `isAdmin`, `hasFeature(`, `permission`, `getItem('token')`, `sessionStorage`, `localStorage`, `Authorization: Bearer`. Mandiant (Google Cloud, 2025) identifies routing manipulation, hidden elements, and JavaScript debugging as the three systemic SPA access-control issues.
- **Tools:** Burp (Site Map, JS Miner "API Endpoints Finder", DOM Invader for canary→request flow), BChecks ("Swagger endpoint found"), `LinkFinder`/`xnLinkFinder`, `jsluice`, `katana -jc`, Param Miner/ffuf for hidden parameters, `feroxbuster --burp`.
- **OWASP anchors:** A01:2025 Broken Access Control Scenario #3 (all access control in front-end → `curl example.com/app/admin_getappInfo` directly); WSTG client-side testing; OWASP API5:2023 Broken Function Level Authorization for hidden-route testing.### Techniques and bypasses
### B. Techniques & bypasses — specific actionable techniques/payload shapes

- **The core test — two accounts, three replays:** for each discovered endpoint: (1) baseline as admin/capture the admin's real request, (2) replay with the low-privilege user's session, (3) replay with no session. Compare *bodies* — an error page with HTTP 200 is not success. Server-side enforcement is the only valid control (OWASP A01:2025).
- **BOLA/IDOR on discovered routes:** `/api/v2/org/{id}/billing` — change `{id}` to another organization's ID. This is the highest-severity outcome of SPA route discovery.
- **Mass assignment from bundle-only params:** hidden JSON fields (`role`, `isAdmin`, `verified`, `accountStatus`) surfaced in request-building code → inject into JSON bodies and observe privileged attribute binding.
- **Unauthenticated/internal endpoint probe:** internal-tooling routes relying on "security by invisibility" — call directly with no auth, a low-privilege session, and malformed/missing tokens. A hidden admin export like `fetch("/api/admin/export?type=csv")` returning admin data to a normal user is Broken Access Control.
- **Version/environment drift:** bundles often reference `/api/v1/`, `/legacy/`, or staging-pattern hosts pointed at production; hand these to `shadow-api` for behavioral diffing.
- **Feature-flag forcing:** flip client-side flags in DevTools to reveal hidden UI, then call the endpoint directly with the original token — a `role === "admin"` check that only hides a button is cosmetic.
- **SSTI/token tampering adjacency:** SPA JWTs in `localStorage`/`sessionStorage` sent as `Authorization: Bearer` — test signature/claims handling per `crypto-and-secrets` after identifying the token flow.
- **DOM Invader canary tracing:** inject canaries to identify the exact code path and variable names that build an API request, then set breakpoints/hooks to reveal dynamically constructed hidden paths.
- **SSR as mitigation signal:** where the SPA uses server-side rendering for page/data access, client-side tampering yields less — adjust impact accordingly rather than assuming the client route is exploitable.### Validation and proof
### C. Validation / proof bar — how to confirm and avoid false positives

- **A path found in a bundle is a lead, not a vulnerability.** The finding exists only when the backend trusts the client or fails authorization. Prove it with the two-account differential and a concrete unauthorized read/action.
- Do not assume an endpoint is admin-only because of its path — OWASP API5 explicitly warns against this; test with a real low-privilege token.
- Read endpoints prove the auth gap without creating state. Never POST `create`/`signup`/`upload` merely to "demonstrate" — destructive writes need explicit per-action authorization (`redteam-mindset` data-minimization rule).
- **Validate leaked keys:** most `AIza...` values are Maps/analytics keys (`CONFIGURATION_NOT_FOUND` on identitytoolkit means Auth is not enabled); do not call them critical secrets without proving capability.
- Compare bodies and status; stop at a minimal PoC — do not dump the whole table once a 200 is obtained.
- Scope-check the API host before testing — an `api.` subdomain may belong to a same-named third party (`recon-scope-triage`).
- Log and monitor evidence: unauthorized-but-successful access should be reported with the exact request, session identity, and response that proves missing server-side authorization.

- **Mandiant's three SPA issue classes:** routing manipulation, hidden element exposure, and JavaScript debugging — test each explicitly: force unknown routes, force hidden UI states, and read/instrument the minified client.
- **An unauthenticated visitor can learn the whole surface:** do not skip bundle collection just because the interesting features require login — the login page bundle often contains every admin and internal route string.
- **Use SSR as a scoping signal, not a blanket excuse:** Mandiant notes SSR can prevent unauthorized viewing/modification; verify which routes actually render server-side before downgrading impact.
- **Endpoint shortlist triage:** prioritize `/admin`, `/internal`, `/export`, `/billing`, `/payments/refund`, and any path the UI never calls; deprioritize static asset and health-check calls.
- **Token storage review:** localStorage/sessionStorage tokens are readable by any XSS and persist across tabs; test token replay and privilege changes per `session`/`crypto-and-secrets` after mapping the SPA's auth flow.
- **Logging/monitoring angle (Mandiant recommendation):** confirm whether unauthorized API calls are logged and alerted — a missing detection control can be part of the finding's impact statement.
- **Combine with server-side parameter pollution:** undocumented parameters discovered in the bundle may reach an internal API behind the frontend — test `#`/`&` injection into JSON/query parameters per PortSwigger's API testing topic.
- **CORS re-check on discovered routes:** an admin route that returns data to any origin with credentials is an independent finding — verify `Access-Control-Allow-Origin`/`Allow-Credentials` per `cors`.
- **Keep the PoC reversible:** use a read endpoint with a low-privilege session and record the single request/response that proves the missing check; avoid creating users, orders, or uploads.

- **Chain-out checklist for each confirmed endpoint:** admin-only route → BFLA (no role check); object ID → BOLA/IDOR; hidden body field → mass assignment; internal base URL → SSRF; stale version → `shadow-api`; prefilled token in Swagger UI → `info-disclosure`.
- **Scope note for "same-named third party" hosts:** many SPAs call a vendor's API on a different domain — verify ownership before testing, and treat vendor-side findings as out of scope unless the program explicitly includes them.### Escalation and related chains
### Related Skills & Chains

- **`api-misconfig`** — once the API is mapped, run the broader misconfig matrix (method tampering, mass assignment, JWT alg confusion) per route.
- **`idor`** — the `account_id`/`order_id` pivots feed straight into IDOR testing across discovered routes.
- **`info-disclosure`** — sourcemaps (`*.js.map`) reconstruct original source for deeper route/secret extraction; same harvesting muscle.
- **`nextjs`** — for Next.js targets, layer the middleware-bypass (`x-middleware-subrequest`) and `/_next/data` route tests on top of this.
- **`redteam-mindset`** — the data-minimization boundary governs step 5: prove the missing check, don't exfiltrate the table.
- **`recon-scope-triage`** — verify the API host actually belongs to the target before testing (don't pop a same-named third party's API).

### Related Skills & Chains

- **`hunt-api-misconfig`** — once the API is mapped, run the broader misconfig matrix (method tampering, mass assignment, JWT alg confusion) per route.
- **`hunt-idor`** — the `account_id`/`order_id` pivots feed straight into IDOR testing across discovered routes.
- **`hunt-source-leak`** — sourcemaps (`*.js.map`) reconstruct original source for deeper route/secret extraction; same harvesting muscle.
- **`hunt-nextjs`** — for Next.js targets, layer the middleware-bypass (`x-middleware-subrequest`) and `/_next/data` route tests on top of this.
- **`redteam-mindset`** — the data-minimization boundary governs step 5: prove the missing check, don't exfiltrate the table.
- **`recon-scope-triage`** — verify the API host actually belongs to the target before testing (don't pop a same-named third party's API).### Sources and related reading
### D. Sources — numbered list of URLs you actually fetched

1. https://www.guidepointsecurity.com/blog/the-secret-life-of-apis-uncovering-hidden-endpoints-and-more (highest-privilege SPA crawl, JS Miner, BCheck Swagger discovery, real-world hidden-admin example)
2. https://cloud.google.com/blog/topics/threat-intelligence/single-page-applications-vulnerable (Mandiant: routing manipulation, hidden elements, API access controls)
3. https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control (Scenario #3: front-end-only access control bypassed by direct curl)
4. https://breachauthority.com/posts/api-endpoint-discovery-through-javascript-bundle-analysis (unauthenticated login page exposes full API map; need for multi-state bundle extraction)
5. https://blogs.jsmon.sh/how-to-find-hidden-api-endpoints-in-webpack-bundles (DOM Invader tracing; BOLA/mass-assignment/drift test categories)
6. https://dev.to/krishna_kumar_75bdf350b26/hidden-api-endpoints-in-javascript-bundles-find-and-prove-them-251h (two-account baseline/test/compare method)
7. https://safeguard.sh/resources/blog/security-testing-single-page-applications (client-side API exposure methodology for React/Vue/Angular)
8. https://safeguard.sh/resources/blog/hidden-risks-of-single-page-applications (bundle routes/flags/keys; server-side authorization requirement)
9. https://blog.nashtechglobal.com/%F0%9F%94%93-hacking-single-page-apps-spas-with-burp-suite (hidden admin export endpoint example, JWT tampering)
10. https://portswigger.net/web-security/api-testing (API recon, docs paths, Intruder hidden-endpoint/parameter discovery)### Additional notes
### When to use this skill

Trigger when:
- A target host returns a tiny HTML shell + big `/static/js/*.js` or `/_next/static/*` bundles (React/Vue/Angular/Next/Svelte SPA)
- You see a subdomain named `console`, `app`, `dashboard`, `portal`, `admin`, `panel`, `manage`, `internal`
- Recon surfaces any `*api*`, `*-api*`, `api.*` host
- A login page is OAuth/SSO-gated (the *frontend* auth tells you nothing about whether the *API* enforces auth)

The core insight: **a SPA is a client to a backend API, and it ships the full map of that API — hosts, routes, sometimes keys — to anyone who views source.** The login page being protected says nothing about whether the API behind it checks tokens. Auth is frequently enforced on the *gateway/login* and missing on a *route group* of the API.

DO NOT skip this because "the app needs login" — that's exactly when this pays off.

---

### 1. Pull the shell + enumerate the bundles

```bash
curl -s https://console.target.com/ -o index.html
# React/CRA:
grep -oE '/static/js/[^"]+\.js' index.html
# Next.js:
grep -oE '/_next/static/[^"]+\.js' index.html
# generic:
grep -oiE 'src="[^"]+\.js[^"]*"' index.html
```
Download every bundle (they can be multi-MB — that's fine, it's all route data):
```bash
mkdir bundles
for j in $(grep -oE '/static/js/[^"]+\.js' index.html | sort -u); do
  curl -s "https://console.target.com$j" -o "bundles/$(echo "$j"|tr '/' '_')"
done
```

### 2. Harvest API hosts, routes, and secrets from the bundles

```bash
B=bundles/*.js
# Backend API hosts (incl. dev/beta/staging variants — often weaker auth)
grep -ohiE 'https://[a-z0-9.-]*(api|console|backend|service)[a-z0-9.-]*\.target\.com[a-z0-9/_-]*' $B | sort -u
# Versioned API base paths
grep -ohiE '/api/v[0-9]+/?' $B | sort -u
# Route literals — minified bundles store routes as STRING segments, not full URLs.
# Grep for quoted "resource/action" strings:
grep -ohiE '"[a-z0-9_-]+/[a-z0-9_/-]+"' $B | tr -d '"' \
  | grep -iE '(login|user|account|order|billing|invoice|payment|deal|report|token|otp|password|reset|admin|profile|auth|upload|export|role|permission|dashboard|wallet|finance|sales)' | sort -u
# Secrets (validate before trusting — most AIza keys are Maps/analytics, not Auth)
grep -ohiE '(AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|apiKey["'"'"']?\s*[:=]\s*["'"'"'][^"'"'"']+)' $B | sort -u
```
**Note:** minifiers store routes as concatenated string segments (e.g. `"account/payment/list"`), NOT full `/api/v2/...` URLs — so a naive `/api/v*` grep returns nothing. Grep for the **resource-word route strings** and prepend the base yourself.

**Lazy-loaded (async) chunks — don't stop at HTML-referenced bundles.** CRA/webpack SPAs reference only runtime+main+vendor in index.html; numbered async route chunks are named inside main.js's chunk map and loaded at runtime, so grepping only `/static/js/*.js` from the shell truncates route coverage to eager chunks.
```bash
grep -oE '[0-9]+:"[a-f0-9]+"' bundles/*main*.js        # {chunkId:"hash"} pairs
# reconstruct /static/js/<id>.<hash>.chunk.js, download each, re-run route/host/secret harvest
# asset-manifest.json (if present) lists them all -> info-disclosure
```

### 3. Establish a CONTROL — find an endpoint that IS gated

Before declaring anything vulnerable, send an unauthenticated request to an endpoint you expect to be protected, and capture what *correct* rejection looks like:
```bash
curl -s -X POST https://api.target.com/api/users -H 'Content-Type: application/json' -d '{}'
# secure → {"error":"Missing or invalid authorization header"} or HTTP 401
```
This is your differential. A sibling API (e.g. a second API host, or a different route group on the same host) is the ideal control — same stack, so a different response = real authz gap, not a quirk.

### 4. Test each route family UNAUTHENTICATED, both methods

For every discovered route, send it with **no `Authorization` header** and compare to the control:
```bash
for r in <routes>; do
  curl -s -o /tmp/r -w "[%{http_code}] $r\n" -X POST -H 'Content-Type: application/json' -d '{}' "https://api.target.com/api/v2/$r"
done
```
Interpret:
- **`401`/`"Missing authorization"`** → gated (correct). Move on.
- **`200` with data** → unauthenticated data exposure. **Finding.**
- **`400 "field X is mandatory"`** → the route processed your request and reached *business-logic validation* without an auth check → **auth bypass; supply the field minimally to confirm.**
- **`200` + verbose DB/stack error** (e.g. `PROCEDURE db_x.sp_y does not exist`) → reached the data layer unauthenticated; also a SQLi-surface signal.
- **Mandatory fields named like `is_admin` / `is_internal` / `requested_by` / `role_id` / `account_type`** → **authorization derived from client-supplied parameters** — set the privilege flag and you self-elevate. Critical-class.

### 5. Pivot & prove (minimally)

- IDs returned by one endpoint (`account_id`, `order_id`, `deal_id`) are the keys the *other* endpoints consume — they prove the whole router is reachable, not just one route.
- Test `dev-`/`beta-`/`staging-` API variants — they frequently have weaker/disabled auth.
- Check the response headers: `Access-Control-Allow-Origin: *` compounds the issue (any web origin reads it from a victim's browser).
- **STOP at minimum-necessary proof.** A handful of records (or a `totalCount`) confirms the missing check. Do NOT enumerate the table — see `redteam-mindset` data-minimization boundary. The finding is the absent auth, not the data volume.

---

### What "the API behind the SSO login" really means

A common, dangerous architecture:
- `console.target.com` (the SPA) → login is **Entra/Okta/Google OAuth** (looks airtight).
- `api.target.com` (the backend) → some route groups enforce the bearer token, **some route groups forgot the middleware.**

The frontend login is theatre if the API doesn't independently validate the token on every route. Always test the API directly, bare, regardless of how locked-down the login UI is.

---

### Anti-patterns

- **"The app requires login, so the API must be protected."** No — test the API directly, unauthenticated. The whole point.
- **"Minified bundle, can't read it."** You don't need to read it — grep it for hosts/routes/secrets. 5 minutes.
- **"`/api/v1/foo` returned 404, so no API here."** Wrong base or wrong method. Try `/api/`, `/api/v2/`, POST not GET, and the exact route strings from the bundle (Express's 404 echoes the path — use it to calibrate).
- **"AIza key found → critical secret."** Validate first — most are Maps/analytics keys (`CONFIGURATION_NOT_FOUND` on identitytoolkit = not Auth-enabled). Don't over-claim.
- **Dumping the whole dataset once you get a 200.** Stop at PoC. (`redteam-mindset`.)
- **Account-creation / write endpoints as "proof".** Read endpoints prove the auth gap without creating state. Never POST a `create`/`signup`/`upload` to "demonstrate" — that's a destructive write needing explicit per-action authorization.

---

### 2. Harvest API hosts, routes, and secrets from the bundles

```bash
B=bundles/*.js
# Backend API hosts (incl. dev/beta/staging variants — often weaker auth)
grep -ohiE 'https://[a-z0-9.-]*(api|console|backend|service)[a-z0-9.-]*\.target\.com[a-z0-9/_-]*' $B | sort -u
# Versioned API base paths
grep -ohiE '/api/v[0-9]+/?' $B | sort -u
# Route literals — minified bundles store routes as STRING segments, not full URLs.
# Grep for quoted "resource/action" strings:
grep -ohiE '"[a-z0-9_-]+/[a-z0-9_/-]+"' $B | tr -d '"' \
  | grep -iE '(login|user|account|order|billing|invoice|payment|deal|report|token|otp|password|reset|admin|profile|auth|upload|export|role|permission|dashboard|wallet|finance|sales)' | sort -u
# Secrets (validate before trusting — most AIza keys are Maps/analytics, not Auth)
grep -ohiE '(AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|apiKey["'"'"']?\s*[:=]\s*["'"'"'][^"'"'"']+)' $B | sort -u
```
**Note:** minifiers store routes as concatenated string segments (e.g. `"account/payment/list"`), NOT full `/api/v2/...` URLs — so a naive `/api/v*` grep returns nothing. Grep for the **resource-word route strings** and prepend the base yourself.

**Lazy-loaded (async) chunks — don't stop at HTML-referenced bundles.** CRA/webpack SPAs reference only runtime+main+vendor in index.html; numbered async route chunks are named inside main.js's chunk map and loaded at runtime, so grepping only `/static/js/*.js` from the shell truncates route coverage to eager chunks.
```bash
grep -oE '[0-9]+:"[a-f0-9]+"' bundles/*main*.js        # {chunkId:"hash"} pairs
# reconstruct /static/js/<id>.<hash>.chunk.js, download each, re-run route/host/secret harvest
# asset-manifest.json (if present) lists them all -> hunt-source-leak
```## Probes

---

## Two-layer recon pipeline (scripted — use this instead of ad-hoc grepping)

> **Source:** adapted from `api-recon` (BaaRai/ARTEX, AGPL-3.0). The grep recipes above are the *manual* fallback for small targets. For any SPA with more than a handful of chunks, run the pipeline: it is the difference between "found 12 endpoints" and "found 340 endpoints with parameters".

The premise: a bundle gives you **paths**, a live session gives you **methods, parameters, and responses**. Neither alone is complete. `bbhunt-recon` maps the surface coarsely; this section is the depth pass when the target is a real SPA or admin console.

### Boundaries — recon stops before exploitation

This pipeline **only maps**. It does not test injection, escalate privileges, or fuzz. The moment you start mutating requests to prove a bug, you have left this skill and belong in a class skill.

| Scope | Allowed | Prohibited |
|---|---|---|
| Target | Enumerate paths, methods, params, routes, UI trigger points | SQLi/XSS/privesc/brute-force/fuzz, destructive ops |
| Auth | Hook + stub to bypass the **client-side** login gate | Asking for/guessing credentials, real login submissions |
| Runtime | Mock responses to get the SPA into its post-login shell | Flows requiring a real backend session |

### The three hard rules

1. **Never Read or grep a >100KB `index-*.js` into context.** It burns the window and returns garbage. Batch-process it with `scripts/harvest_static.py`.
2. **Never hand-write an extraction script.** Edit the OUTDIR copy of `harvest_static.py` and rerun. Hand-written throwaways are how recon runs produce three inconsistent endpoint lists.
3. **After 2 failures on the same command, switch strategy.** Read the tool log, adjust the harvest regex, or read the reference. Repeating a failing grep is not work.

### Scripts and gates

`scripts/` are **templates**. Copy into your hunt `OUTDIR`, adapt to the target, record what you changed in `CHANGES.md`, then run.

| Gate | When | Script → OUTDIR copy | Typical edits |
|---|---|---|---|
| **A (static)** | Before the first harvest | `harvest_static.py` / `spider_mpa.py` | Usually none. Adjust endpoint regex, webpack/Vite `publicPath`, or MPA exclude list only when the manifest doesn't match |
| **B (runtime)** | Before depth/coverage | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage keys, neutralized success values, stubs, login regex, API prefix, hash vs history routing |

### Phase 0 — classify

Fetch the entry HTML and create `OUTDIR` (never modify `scripts/` in place).

- **SPA**: empty shell + `<div id=app>` + chunk references → Phase 1–5
- **MPA**: SSR + `<form>`, no endpoint bundle →
  ```bash
  python3 OUTDIR/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
  ```
  Produces `forms.txt`, `links.txt`, `api_inline.txt`. If forms ≈ 0 it is actually an SPA — switch to Phase 1.

### Phase 1 — static harvest

```bash
cp scripts/harvest_static.py OUTDIR/
python3 OUTDIR/harvest_static.py <BASE_URL> OUTDIR
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

Parses entry HTML → webpack/Vite manifest → downloads every lazy chunk → emits `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt`.

- Chunk count vs manifest mismatch → fix harvest and rerun. Do **not** hand-curl chunks one at a time.
- `api_static.txt` suspiciously small → loosen the endpoint regex in the OUTDIR copy and rerun.
- From here on, grep **only** `OUTDIR/js/*.js`, and always pipe through `head -20` or `-m 5`. Keep path summaries in the conversation, not bundle fragments.

### Phase 1b — parameter reverse engineering

Paths come from Phase 1. Parameters need their own pass. **Completion bar:** for every important endpoint you can state field names, transport location, type, required/optional, sample value, confidence.

**Transport shapes** — annotate each endpoint `transport: query|json|form|graphql|encrypted`:

| Shape | Where params live | Look for statically |
|---|---|---|
| REST JSON | body + query | `(params\|data\|body)\s*:\s*\{` near the path anchor |
| GraphQL | `variables` | gql templates, `$page: Int` |
| Form | urlencoded | `<form>`, `FormData` |
| Upload | multipart | `FormData.append` |
| Path params | `/user/:id` | route tables, `useParams`, `$route.params` |
| Encrypted/signed | wrapped in `sign`/`data` | hook the crypto function's inputs (reference §D) |

**Anchor window expansion** — anchor on a known path, widen the window to find the payload-assembly object:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| Wrapper layer | Parameter clues |
|---|---|
| axios instance | `data` / `params` |
| Unified request helper | Global fields injected by interceptors |
| OpenAPI client | Generated method signatures |
| React Query / SWR | The hook's second argument |
| Vue composable | Composable inputs |

Type leftovers that leak field names: `yup`/`zod` schemas, `Form.Item name=`, embedded Swagger. → write `param_candidates.json`: `{ path, fields[], source: "static-callsite", confidence }`.

**Binding layer** — `Form field → onFinish/handleSubmit → transform → API payload`. Walk the DevTools call stack up from `fetch`/`XHR.send` to the assembly function.

**Three assembly questions** (distinct from the three auth gates below): *Assembly* (where the payload is built), *Validation* (required/pattern/enum), *Transport* (path/query/body/multipart/headers).

### Phase 2 — the three auth gates

Grep `OUTDIR/js/` and write findings to `config.json`:

| Gate | Question | Keywords |
|---|---|---|
| **Render gate** | How does the app decide the user is logged in? | `isLogin`, `getToken`, cookie/localStorage |
| **Interceptor gate** | What triggers a redirect to `/login`? | `response_code`, `errno`, axios interceptor |
| **Content gate** | Where do menus/permissions come from? | `menu`, `permission`, `role`, `acl`, `routes` |

Never treat a localStorage key *name* as a credential — confirm it from the chunks or the request chain.

### Phase 3 — runtime capture

**Credential-free mock strategy.** This is the trick that makes the pipeline work without valid accounts:

1. Intercept and stub bootstrap endpoints (login, permissions, menus) with `preload.js` / `runtime_harvest.js`.
2. Return mock bodies for business endpoints that are structurally correct, carry a success business code, and may have empty data.
3. Keep the frontend rendering post-login pages even under 401, so more XHR/fetch/WebSocket traffic fires.
4. **Empty tables and blank modules are expected.** Do not switch to real login or vulnerability testing because the data is empty.

> **In one sentence:** use mocks to pry open the frontend routes and component mounting, and **record outbound requests only**. What the backend returns doesn't matter — what matters is *which other endpoints the frontend still calls*.

Three stub layers, applied in order:

| Layer | Scope | Purpose |
|---|---|---|
| L1 precise | auth/permissions/bootstrap | Pass first-screen auth |
| L2 negative fix-up | All JSON responses | Not-logged-in code → success |
| L3 fallback | `/api` etc. unmatched by L1 | Empty success body to open the UI |

Run modes (`"runtimeMode"` in `config.json`):

| Mode | Engine | Best for |
|---|---|---|
| `depth` | `runtime_harvest.js` (Puppeteer) | API inventory, METHOD/params/response bodies, WS/SSE, reproducible batches |
| `coverage` | browser + `preload.js` | Clicking tabs/modals/tables for feature depth |
| `both` | depth then coverage | Most complete, slowest |

```bash
cd OUTDIR && npm ci --ignore-scripts
node runtime_harvest.js config.json
```

**Dependencies:** the Python scripts are stdlib-only (`re`, `html`, `concurrent`, `sys`) — nothing to install. The runtime harvester needs `puppeteer-core` (in `scripts/package.json`) plus a local Chrome/Chromium binary; point `config.json` at it. `preload.js` needs no build step — it is injected at document-start.

Verify `window.__API_RECON_PRELOAD__` exists and business paths don't fall back to `/login` (watch hash routing).

**Coverage enumeration (mandatory in `coverage`/`both`):** click each nav item and wait 1–3s; tabs (`role=tab`, `.ant-tabs-tab`); table first-row view/edit/detail; toolbars (export/filter/create — **avoid irreversible deletes**); merge APIs after each module; use controlled `pushState` for routes not in `routes.txt` (SPA only).

**Parameter trigger matrix** — record once per operation type per module, then diff the samples:

| Operation | Parameters usually gained |
|---|---|
| List first screen | Pagination + default filters |
| Click search | keyword, filter |
| Advanced filter | more optionals |
| Create/edit | full entity |
| Bulk/export/sort | `ids[]`, `exportType`, `sortField` |

> **Under stubs the outbound body and headers are still real.** The request is the source of truth.

### Phase 4 — permission tree restoration (only if modules render blank)

Trigger: module pages blank, or only bootstrap APIs per route → the content gate hasn't passed.

| Symptom | Meaning |
|---|---|
| Inside the shell | Render + interceptor gates passed |
| Sidebar items missing / blank on click | Incomplete stub shape or permission codes |
| Same few APIs per route | `v-if permission` not passing |
| `routes.txt` far smaller than the bundle | Complete it from the auth module |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
python3 OUTDIR/extract_route_map.py OUTDIR/js OUTDIR/
python3 OUTDIR/build_perm_tree.py OUTDIR/js OUTDIR/ --config OUTDIR/config.json
```

Typical chain: `role_permissions` (flat codes) + `permissions/all` (tree) → `getResultTree` → `userRouteAuth[CODE].url`. After updating `config.json`, **rerun Phase 3**.

### Phase 5 — merge and hand off

| File | Content |
|---|---|
| `api_merged.txt` | `METHOD /path [params] [static\|runtime\|both]` |
| `params_merged.json` | Merged fields + confidence (high/medium/low/awaiting-trigger) |
| `site_map.json` | Routes, APIs, params, feature points, limitations |

Error-driven inference is allowed within scope: send incomplete requests and read the 400 (`field 'x' is required`, enum errors) — **this is parameter recon, not vulnerability testing**.

**Definition of done** — recon is not complete until:

- [ ] Static harvest produced `api_static.txt`, `routes.txt`, `js/`
- [ ] At least one runtime mode ran; `coverage`/`both` had working hooks
- [ ] Business paths do not redirect to `/login`
- [ ] Parameter trigger matrix + `params_merged.json` exist for `coverage`/`both`
- [ ] `site_map.json` written and handed to the ledger in `bbhunt-methodology`

Then hand `api_merged.txt` + `site_map.json` to `bbhunt-idor` / `bbhunt-authz-bypass` / `bbhunt-api-misconfig`. Recon stops here.

**Blind spots to record honestly:** JSVMP, WASM payload assembly, strict HMAC/mTLS, gRPC-web, Next.js RSC/Server Actions. Static is the safety net — when runtime is blocked, static still enumerates endpoints.

## Supporting data

- `scripts/harvest_static.py` — SPA static harvest (manifest → chunks → endpoint/route extraction)
- `scripts/spider_mpa.py` — MPA crawler (forms, links, inline APIs)
- `scripts/preload.js` — document-start browser hook (auth stub, route neutralize, request recorder)
- `scripts/runtime_harvest.js` — Puppeteer depth harvester (methods, bodies, responses, WS/SSE)
- `scripts/extract_route_map.py`, `scripts/build_perm_tree.py` — permission-tree restoration
- `wordlists/api.txt` — API path wordlist for undocumented-endpoint probing
- `references/api-recon-reference.md` — grep recipes, `config.json` template, troubleshooting, hook internals
- `bbhunt-methodology` — orchestrator, state machine and class router
