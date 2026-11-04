# Oilgate Cleaning

A polished public inquiry site, protected cleaner/job management, and functional local persistence. Staff Google PKCE, shared PostgREST, delivery/outbox and ASGI production-path code are implemented but disconnected by default. Nothing has been deployed, sent, booked, granted or configured on a real provider.

## Run locally

Python 3.11+; the default local service needs only the standard library:

```powershell
python -m backend.server --port 8173
```

Open http://127.0.0.1:8173 and stop with Ctrl+C. Use this exact address, not localhost: Host and mutation Origin are checked. Binding is hard-coded loopback. The public site preserves review/edit/copy and adds an explicit **Save inquiry locally** action with a UUID receipt. Nothing is emailed or booked. Use sample details only. SQLite persists in `.state/cleaning.sqlite3`, outside served assets; `CLEANING_DB_PATH` can select another approved private local path. The file is not encrypted; OS permissions and private backups remain operator responsibilities. State and secrets are gitignored.

`/manage` and all of its assets require server-verified staff identity. With defaults they refuse access. `/staff` shows the Google sign-in interface with a disabled/unconfigured state. There is no default password, admin signup, token paste form, runtime synthetic identity, service-role credential or authorization from email/client metadata.

For the installed ASGI runtime, `python -m backend.asgi` serves the same routes at http://127.0.0.1:8174. It requires the exact dependencies in `requirements.lock`; none were installed for this task. This launcher also binds only to loopback, uses one process for ephemeral session state, disables access logs and automatic proxy trust, and bounds concurrency/request timeouts.

## Functional behavior

Managers can list/review/close inquiries, convert one inquiry to one planned job, create/list cleaner profiles and jobs, assign cleaners and advance jobs. A cleaner sees only assigned jobs linked to their verified configured UUID and can advance those jobs; they cannot read inquiries, list the team, create/reassign work or mutate other assignments. Profile creation never grants staff access. A linked UUID must already be approved as a cleaner.

Public `POST /api/inquiries` and private creation require `Idempotency-Key` (16-80 letters/digits/underscores/hyphens). A matching retry returns the same receipt/record; changed content under that key returns 409. Unique inquiry/job linkage prevents duplicate conversion. Updates require current integer `version`; stale updates return 409. Jobs advance Planned to In progress to Complete; inquiries advance New to Reviewed/Closed to Closed. Lists are bounded to 500 newest records. Deletion, profile editing, pagination and a staff membership editor are not implemented.

Private collections: `/api/manage/inquiries`, `/api/manage/jobs`, `/api/manage/cleaners`. Updates: `PATCH /api/manage/{inquiries|jobs}/{uuid}`. Public intake returns only receipt/storage status, never saved contact details. All SQL values are parameterized and UI text is escaped. Script-shaped notes are stored/rendered as text.

Exact assets only are served. Source, config, database, tests and offline demo are not routes. Traversal, encoded/query/unknown paths, unexpected Host/Origin, cross-site sensitive requests and unsupported methods are refused. Bodies require JSON and one Content-Length, no Transfer-Encoding, max 16 KiB; invalid/unknown fields, duplicate JSON keys, malformed types and inconsistent framing are rejected. Public intake has a simple in-memory 30/minute cap; this is not distributed production abuse protection. Responses use no-store, no-referrer, nosniff and a same-origin CSP. Legitimate external top-level navigation to the public home/staff pages and the bound OAuth callback is allowed without granting cross-origin API access.

## Staff Google PKCE

`CLEANING_GOOGLE_LOGIN` defaults false. The implementation follows the existing Oilgate Google social pattern and current GoTrue/Auth contracts: `/authorize?provider=google` with S256 challenge, followed by backend `POST /token?grant_type=pkce` with `auth_code` and server-held `code_verifier`. It does not use the separate Supabase OAuth-server `/oauth/*` flow, register a client or create a Google OAuth grant.

`GET /auth/bootstrap` creates a five-minute HttpOnly SameSite=Lax browser-bound flow and same-origin anti-CSRF value. `POST /auth/begin` requires exact Origin, cookie and anti-CSRF header. The fixed callback is `<exact-app-origin>/auth/callback`; an opaque app nonce is included as `?state=...` inside redirect_to, separate from GoTrue's provider state. Provider configuration must approve that exact origin/path with only the required nonce query variation. No request can supply an arbitrary redirect target.

The callback accepts one code/state pair, verifies cookie/nonce/origin/phase/expiry and consumes the flow before exchange. Tokens/verifiers stay server-side; refresh/provider tokens are discarded. The access token is server-verified through `/auth/v1/user`, then its canonical UUID must match explicit Cleaning staff configuration. Anonymous identity, email, user_metadata and client roles cannot authorize access. The browser receives only an ephemeral HttpOnly session cookie. Callback responses immediately redirect to clean `/manage` or `/staff`, including malformed/error/oversized callbacks; codes/provider errors are not rendered or logged. The UI locks and clears retained records at known expiry, on logout or when access revalidation fails.

Sessions last at most 30 minutes and no longer than the provider token expiry, vanish on restart and are reverified for every protected request. Cookie mutations require exact Origin and X-CSRF-Token; bearer mutations also require Origin. Secure cookies are emitted for configured HTTPS origins. `/api/session` remains a server-token integration bridge, not a token-paste login. There is no token localStorage/sessionStorage or frontend refresh logic; expired sessions require sign-in again.

**Upstream Google/Supabase social authentication may create an Auth user if the existing provider permits signup.** The app does not call signup or grant Cleaning membership. Provider signup policy, existing Google configuration, exact callback allowlist and approved staff UUIDs must be confirmed before enabling a real flow. No real login/provider request occurred in this task.

## Shared repository and delivery

Default `CLEANING_REPOSITORY=local`. `shared` explicitly selects a new configurable PostgREST adapter with approved HTTPS origin/workspace and publishable key. Private calls forward the verified user's token; no service-role or fallback identity exists. Public calls use only a constrained intake RPC and cannot read contact records. Capability-driven UI/receipts distinguish on-machine SQLite from the shared contract.

`docs/shared-contract-v1.draft.sql` is **new, unapplied, PostgreSQL-untested code**, not a discovered live API. It defines isolated schemas, scoped UUID memberships/RLS, idempotent transactional intake, optimistic commands, declarative cleaner membership linkage, transition guards and a durable outbox. Public intake is the sole constrained definer function, owned by a proposed NOLOGIN/NOBYPASSRLS ingest role with column-limited rights; other functions use invoker security. Public PII SELECT is never granted. Intake EXECUTE permission and workspace enablement are deliberately withheld pending platform review/activation. The earlier `shared-schema.draft.sql` is only the initial deny-all design; do not apply both drafts. Supabase CLI and a running PostgreSQL/Docker engine were unavailable, so no migration filename or applied/tested claim was invented.

The local SQLite outbox is queued in the same transaction as intake, deduplicated by inquiry and never automatically dispatched. `Outbox` and `SharedOutbox` implement claim/completion, bounded retry/backoff and unknown outcome handling. The shared claim/completion RPC is part of the new unapplied contract. A provider-neutral `SMTPTransport` implements only verified TLS (SMTP_SSL or STARTTLS) with explicitly supplied approved sender/inbox/host, deterministic Message-ID and no request-controlled recipient. It is disabled without explicit complete configuration. No vendor or destination is inferred and no worker/send route is started.

SMTP does not provide exactly-once delivery. Disconnect after DATA starts, uncertain completion, malformed transport results or expired inflight leases become **unknown/manual review**, with no automatic resend. Known temporary rejection retries with backoff, at most five attempts; permanent rejection becomes dead. A known accepted DATA response is sent even if closing the connection fails. Shared completion uncertainty leaves an inflight lease which expires to unknown. No live email was sent.

## Production-path activation and Coolify

See `backend/config.example.env` for placeholders. Nothing auto-loads or installs credentials. Default mode is local. Production startup requires explicit activation plus a shared repository, approved Auth/publishable key/staff map, enabled Google sign-in, exact HTTPS app origin, exact trusted proxy IP and 40-character source SHA. Partial configuration fails closed. The stdlib server refuses production; only the ASGI transport supports the production path. Completing configuration is not proof of deployment or a working staff login.

`ProxyPolicy` requires the configured peer IP, exact Host and exactly one X-Forwarded-Proto=https. It rejects other Forwarded/X-Forwarded headers instead of guessing trust. The actual Coolify header contract is unverified; the approved proxy must strip unsupported headers or the policy must receive a reviewed, narrowly tested adaptation. Only exact loopback `/live` and `/ready` probes have a separate safe health-only path. No sensitive route bypasses proxy or staff checks.

`Dockerfile` requires a reviewed immutable PYTHON_IMAGE digest with no default, pins dependencies, runs as 1001:1001, copies only required assets/source, and publishes no ports. Its default production environment refuses incomplete activation. The launcher remains loopback; a verified approved proxy/network arrangement is still required. `deploy/coolify-candidate.json` records resource/health/ownership placeholders and zero published ports. It is not registered infrastructure. No container was built or started.

`/live`, `/ready`, `/api/version`, `/api/runtime` expose bounded status; older health/version aliases remain. Readiness checks the repository contract, and in production also Auth health. Configuration/readiness never claims a successful staff login, enabled public intake grant, delivery or release acceptance: `release_verified` and `production_ready` remain false until separate release evidence exists. Public revision data is only app version/source SHA/mode, not environment or credentials.

Before release: resolve the actual shared platform owner/resource; review, apply and test the new schema/RLS/role/contract through an approved generated migration; configure approved provider/signup/callback/staff policy; verify recipient/transport and worker ownership; provide the immutable runtime image, proxy/header/network contract, candidate hostname, protected secrets and source enrollment; test backup/restore, audit/abuse controls, monitoring and rollback; observe Coolify Auto Deploy FINISHED and matching SHA/health/authenticated business results. No deployment, DNS, resource, grant, account, secret, payment, rental, Pepper/STR/Ops or message action is authorized by these files.

## Verify and evidence limits

```powershell
python -m unittest discover -s tests -v
node --check public/app.js
node --check public/local-intake.js
node --check staff/app.js
node --check management/app.js
```

Tests use temporary local state and test-only provider transport/verifier fixtures. They cover original SQLite restart persistence, intake-to-manager, role/object isolation, CSRF, idempotency and stale writes; real PKCE request shapes/state/challenge/exchange/verification with synthetic responses; shared request shapes and error sanitization; outbox/SMTP retry versus uncertain outcomes; conditional production config and ASGI/proxy/framing boundaries. They make no real Auth/PostgREST/SMTP call. Parent independently verified local browser flows, PKCE and installed-Uvicorn loopback transport. PostgreSQL schema/RLS behavior, container build and actual platform/provider behavior remain unverified.

## Offline previews

Open `public/index.html` directly for review-only design preview, or serve `public/` on a separate loopback static server. No backend means no save action. `private/` is the preserved synthetic/session-only management demo, not access-controlled staff software. It is not served by the backend and has no public link. Never serve the parent directory or expose the offline management demo publicly.

```powershell
python -m http.server 8171 --bind 127.0.0.1 --directory public
python -m http.server 8172 --bind 127.0.0.1 --directory private
```

Use separate terminals and stop with Ctrl+C. The original ZIPs are unchanged. All illustration/CSS/JS assets are local. Public content uses only the owner-supplied Oilgate Cleaning name and general house/STR cleaning intent; contact, coverage, pricing, credentials, availability and privacy terms remain unconfirmed. No invoices, guest records or Realty identities were used. Parent owns final independent evidence and durable handoff.
