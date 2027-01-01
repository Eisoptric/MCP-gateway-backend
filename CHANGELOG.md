# Changelog

Notable changes to MCP Gateway Backend. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Uvicorn 0.58.0. Both dependency locks use the 2026-12-18 UTC cutoff. CI reproduces the locks, installs them on Windows and runs the shared-store tests against PostgreSQL.
- `HEAD /mcp` explicitly returns 405 so a probe cannot replace the active event stream’s notification queue when the framework falls back to GET.
- google-cloud-secret-manager 2.31.0 to 2.34.0 and pydantic-settings 2.16.3 to 2.16.4. The locks are regenerated as `requirements.in` describes, with `--exclude-newer 2026-12-14`, which also covers the earlier exception for ruff 0.17.7. The deploy and provisioning workflows use `google-github-actions/auth` 3.1.0.
- **The hosted service is stopped; the gateway is now something you host yourself.** Eisoptric switched off `api.eisoptric.com` and `console.eisoptric.com` in December 2026. The deploy workflow runs only when started by hand, so a push to `main` no longer deploys. `infra/gcp/README.md` says how to stop and start a deployment.
- The README, in English and Chinese, is rewritten for self-hosting: creating the KMS key, passing Google credentials to the container, running outside Compose, and the places that still name Eisoptric's addresses. It also corrects what had gone stale: the sign-in example sent the plain password, which the API refuses for accounts made in the console; agents cannot be created through `/agents`; the first start creates an organization, not an admin; and Memorystore is no longer part of the deployment.
- **Sized for a `db-f1-micro` database.** Cloud Run deploys the API with at most 2 instances (`MAX_INSTANCES`, was 10) and every service with a pool of 3 connections plus 2 under load (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`), so all of them together stay under the instance's connection limit. Raise them together with the database tier.
- Migration `071_drop_legacy_schema` drops the `agent_mcp_servers` table and the unused `audit_logs.content_until` and `approvals.requested_amount` columns. No deployed revision reads them since `070_shared_keys`.
- **No more Redis.** Rate limits, the addresses an account signed in from, TOTP replay checks, MCP OAuth refresh locks and MCP session records now live in a Postgres table, `shared_keys` (migration `070_shared_keys`), and instances pass session notices over Postgres `LISTEN`/`NOTIFY`. Memorystore is no longer provisioned or mounted: `REDIS_URL`, `REDIS_URL_SECRET`, `REDIS_CA_SECRET`, `REDIS_INSTANCE`, `REDIS_TIER` and `REDIS_SIZE_GB` are no longer read, `/status` no longer lists Redis, and Compose no longer starts it. Limits and marks start empty after the switch, and an agent connected during the deploy reconnects. Each API instance now holds one more database connection, for its listener.
- **The API, the worker and the migration job reach Memorystore by Direct VPC egress; no serverless VPC connector.** They deploy with `--network`/`--subnet` (`VPC_NETWORK`, `VPC_SUBNET`, both `default` when unset), private ranges only, and `--clear-vpc-connector`, so a revision that used a connector drops it. The Redis timeouts first blamed on Direct VPC came from a `REDIS_URL` secret that still pointed at the Memorystore instance from before it was recreated on December 5, 2026; with the secret fixed, Redis answers. `VPC_CONNECTOR` and `SERVERLESS_VPC_CONNECTOR` are no longer read. See `infra/gcp/README.md`, "Network".
- **On Cloud Run, startup waits for Redis.** A new instance may not reach Memorystore at once, so the API and the worker now retry the Redis ping for up to two minutes before failing the start, where they used to give up after the first try.
- **The worker scales to zero.** `gateway-worker` no longer keeps one instance with CPU always allocated. Cloud Scheduler calls `POST /internal/worker/tick` once a minute (`GATEWAY_WORKER_TICK`, set up by `infra/gcp/worker-scheduler.sh`), and the worker is billed only while a tick runs. Approvals expire, and webhooks go out, up to a minute later.
- **Saturn MCP is now MCP Gateway, by Eisoptric.** The repository moved to [eisoptric/MCP-gateway-backend](https://github.com/eisoptric/MCP-gateway-backend), and the public addresses to `api.eisoptric.com`, `ws.eisoptric.com` and `console.eisoptric.com`.
- **Breaking: nothing signed or sealed before this version opens after it.** Every domain-separation label changed from `saturn-*` to `eisoptric-*` (login and member-wrap derivation, payload keys, credential encryption, approval digests, TOTP backups, recovery keys), so existing passwords, sealed credentials, wrapped member keys and webhook signatures from earlier versions no longer verify. Deploy it to a fresh database, or plan a re-enrolment.
- `infra/gcp/move-project.sh` builds the deployment in a new Google Cloud project (`eisoptric-prod`) and copies the secrets that still hold from the old one, renamed from `SATURN_` to `GATEWAY_`. The database and Redis start empty.
- **No load balancer.** On Cloudflare's free plan the API deploys with ingress `all` behind the origin secret Cloudflare adds. `infra/gcp/cloudflare-ingress.sh` and the `CLOUD_RUN_INGRESS` variable are gone, and the deploy no longer warns about ingress.
- Settings are read from `GATEWAY_*` (was `SATURN_*`, for example `GATEWAY_KMS_KEY`, `GATEWAY_GOOGLE_OAUTH_CLIENT_ID`), headers are `X-Eisoptric-*` and `Eisoptric-Webhook-*`, the cookies are `eisoptric_session` and `eisoptric_oauth`, the OAuth scope is `eisoptric.mcp`, and an agent resubmits an approved call with `gatewayRunId` (was `saturnRunId`). The default organization id is `org_default` (was `org_saturn`): an existing deployment sets `DEFAULT_ORG_ID=org_saturn` to keep its organization.
- **Breaking: no admin password is seeded.** `SEED_USER_PASSWORD` and `SEED_USER_NAME` are gone, and startup creates only the default organization. The first platform admin signs up by email at `SEED_USER_EMAIL`: the emailed code proves the address, and the account becomes platform admin while the platform has none, recorded as `platform_admin_bootstrapped`. Once any platform admin exists nothing is promoted again, so a demotion sticks. A database seeded earlier keeps its admin.

### Added

- `WEBAUTHN_RP_ID` sets one passkey relying party for every trusted origin under it. Cloud Run deploys with `eisoptric.com`, so a passkey added in the console also signs in to ops. Each origin is still checked against `CORS_ORIGINS`. Passkeys added before this belong to their own host and must be added again.
- `mcp.resend.com` (Resend) is an approved MCP host. It signs in with OAuth through `api.resend.com`, which takes dynamic client registration and PKCE.
- Organization admins approve their own MCP hosts at `/mcp-servers/allowed-hosts`, beside Eisoptric's `ALLOWED_MCP_HOSTS`. Custom servers on those hosts can now be connected; before, any host outside Eisoptric's list was refused. Approving a host needs a recent sign-in, and the change is recorded. A removed host stops calls at once. Migration `067_mcp_allowed_hosts` adds the table.
- At most 256 upstream HTTP clients are kept, one per host. The least recently used one is closed 180 seconds after it is retired, so a call still using it can finish.

- `mcp.cloudflare.com`, `run.googleapis.com`, `redis.googleapis.com`, `sqladmin.googleapis.com` (Cloud SQL), `api.alphaxiv.org` and `mcp.withwandb.com` are approved MCP hosts. Google sign-in may now ask for `auth/run`, `auth/redis.read-write` and `auth/cloudsql`, the one scope each of those servers advertises; `cloud-platform` is still never requested.

### Security

- FastAPI 0.168.3 includes the fix for [GHSA-f56c-v883-vx8r](https://github.com/fastapi/fastapi/security/advisories/GHSA-f56c-v883-vx8r) in request parameter processing.
- `GET /org/credentials` now needs team write access. Before, any active member could read the provider, endpoint, secret names and paths of the organization's credentials.
- A connection now carries a generation that changes whenever its endpoint, credential or tools are replaced (migration `072_mcp_connection_generation`), and the stored grant is stamped with it. A call that began before a replacement gets `409 MCP connection changed; try again` instead of sending the new credential to the previous endpoint.
- Upstream MCP sessions are kept per organization and connection, not per credential. Two organizations, or two connections, that use the same upstream credential no longer share a session id or its cookies. Replacing a connection, refreshing its token or removing it forgets its sessions.
- An MCP sign-in cannot be finished after the admin who started it lost team write access or was disabled, or after the organization was suspended. The change cancels the pending sign-in, and the callback checks the access again before it exchanges the code.
- An approval asked under a tool set's fallback, with no policy, is invalidated once a policy covers that call, before a vote or the execution counts. Any difference in the policy or its version invalidates now; before, only a version difference on a request that had one did.
- The limit of 100 pending approvals per agent holds under concurrent requests: the count and the insert run under a lock on the agent's row.
- A member without agent access no longer gets the organization's MCP servers through `mcp_gateway` in `GET /org` and `GET /auth/me`. The lists beside it were already empty for them, but the gateway status still named every server and its endpoint.
- A member without team read access (the operator and viewer roles) no longer sees who registered an agent. `GET /agents`, `GET /agents/{id}` and `PATCH /agents/{id}` leave out the person's id, name and email, and these and the workspace summaries leave out `profile_id`, which contains the person's id. That includes agents they registered themselves.
- `python -m app.cli.reseal` writes to Secret Manager before it commits the database. Before, a Secret Manager failure after the commit left the vault half under the old key, and the command could not be repeated, because the database no longer opened with the old key. Now such a failure rolls the database back, and running the command again finishes the job.

### Fixed

- `POST /mcp` and `GET /mcp` give their database connection back after signing the agent in, before the rate limit or the session lookup takes one of its own. Each request held one connection while waiting for a second, so enough agents calling at once could use up the pool and wait on each other.
- A mistyped code on the agent sign-in page (`/oauth/login/code`) ended the sign-in with "That code is incorrect or expired", with no field to try again, so one typo meant starting over for a new code. The page now shows the form again with the same challenge and a message, while the challenge still has guesses left (5 per code, as before). It ends the sign-in only once the code is used up or expired, and then says to start again. The console's sign-in already kept the form.
- An MCP server's refusal read only "MCP server returned HTTP 403" (or another status), so a disabled Google MCP service, a missing permission and a server's own rule looked the same. The message now ends with the server's reason, with credentials removed and cut to 200 characters. Two Google refusals get a fixed sentence, because Google's text names the operator's Google Cloud project: the MCP service is not enabled, or the sign-in did not grant the needed access. The full answer, without credentials, is logged as a warning.
- Drafting or optimizing a policy with the model failed with only "Policy model request failed", and nothing was logged, so a wrong key, model name or URL looked the same. The message now names the cause by the provider's status (key rejected, endpoint or model not found, rate limited or out of credit, request rejected, provider error, timeout, unreachable). The provider's response, with the key removed, is logged as a warning. It is never shown in the console.
- Signing in to connect an agent failed on iOS with "Start again from the agent to sign in". The sign-in pages send `Referrer-Policy: no-referrer`, so WebKit posts their forms with `Origin: null`, which the cross-site check refused. A null origin is now accepted when `Sec-Fetch-Site` is `same-origin`; with any other value, or none, it is still refused.
- The OAuth sign-in fields use 16px text, so iOS no longer zooms into them.
- Sixteen marketplace servers could not be connected because their hosts were missing from `ALLOWED_MCP_HOSTS`: Google Sheets, Docs, Slides and Drive, Canva, Figma, Adobe, Microsoft 365, Etherscan, Vercel, Indeed, Spotify, Booking.com, Sumsub, Northwest Registered Agent and Plaid. Their hosts are added, and so is `mcp.slack.com`, Slack's fixed MCP endpoint.

### Changed

- pydantic 2.14.2 to 2.14.3 (with pydantic-core 2.50.4) and SQLAlchemy 2.1.6 to 2.1.8. The locks are regenerated with `uv pip compile` and `--exclude-newer 2026-11-06`, as `requirements.in` describes, and the older per-package exceptions are dropped, since that date covers them. This replaces Dependabot's #29 and #26, whose locks were made another way: they dropped platform markers (uvloop on Windows) and added gRPC extras.
- The organization's default policy can be deleted. Before, deleting it was refused with "Change its rules or pause it instead". Once it is gone, a tool no policy has a rule for follows the agent's tool set, and connecting a server does not recreate it. Its description stays reserved, so no other policy can pass for it.
- Gmail sign-in asks for `gmail.modify` instead of `gmail.readonly` and `gmail.compose`. Google's Gmail MCP server has tools to label, trash and mark mail as spam, which the narrower scopes did not allow. `gmail.modify` also covers reading and drafts, and cannot delete mail permanently. Full `mail.google.com` is never requested. Connections signed in before this keep their old grant until they sign in again.
- Google Calendar sign-in asks for `calendar.events` instead of `calendar.events.readonly`, beside `calendar.calendarlist.readonly` and `calendar.events.freebusy`. Google's Calendar MCP server creates, updates and deletes events and answers invitations. Full `calendar`, which also manages calendars and sharing, is not requested.
- When no policy has a rule for a tool, the agent's tool set now decides: the call waits for approval if the tool's item is marked for approval, and runs otherwise. Before, such a call was denied (with `POLICY_DEFAULT_DENY=true`, the default). A tool that has rules but no matching rule is still denied, and so is a tool outside the agent's tool set. The decision reason names the tool set. The tool set is read on every call, so a change applies to the next call and to the check before an approved call runs. The startup report of agents without a policy now leaves out agents with a tool set.
- A tool set item now requires approval unless it says otherwise (`approval` defaults to `true` in the API and the model). With no policy rule, that setting decides the call, so a tool added without a setting waits for a person. Existing items keep their value. An API client that sends an item without `approval` now gets approval, including for an item that was set to allow.
- Eisoptric's Google OAuth app now asks each Google MCP host only for its own scopes (`_GOOGLE_SCOPES` maps host to scopes). Before, one shared list was matched against whatever a server advertised, so any Google server listing another one's scope got it too. Sheets, Docs and Slides get `spreadsheets`, `documents` and `presentations`; Drive gets `drive.readonly` and `drive.file`, never full `drive`. A Google host with no entry, including one an organization approved, gets no scope.
- The outside uptime check moved from a scheduled GitHub workflow to Cloud Monitoring, created by `infra/gcp/uptime-checks.sh`, with an email alert. On the Cloudflare free plan, Bot Fight Mode answered every run from GitHub with a 403 while the API was up.

## [0.1.0] - 2026-11-16

This is the first tagged release, and it ends the first phase of development. The gaps that are known and not yet fixed are listed under [Known limitations](README.md#known-limitations) in the README.

### What it includes

- **MCP gateway.** Agents connect to one MCP endpoint and sign in with OAuth. Each agent sees only its assigned tools. Eisoptric holds the upstream credentials and OAuth tokens in an ML-KEM-1024 vault whose root key stays in Cloud KMS.
- **Policies and approvals.** A policy decides every tool call, and a call with no matching policy is denied. Calls can be held for a person's approval, and the approval is bound to the exact arguments.
- **Audit.** Tool arguments and upstream results are encrypted to the organization's key and to the keys of approved members. Changes to policies, tool sets, members and agents are recorded too.
- **Accounts.**
  - The password verifier is derived in the browser with Argon2id.
  - Passkeys, TOTP and emailed codes.
  - Step-up for sensitive changes.
  - Admins must have a passkey or TOTP.
- **Operations.**
  - `/health`, and `/status` with 90-day availability.
  - Structured request logs that carry a trace.
  - A scheduled uptime check.
  - Deploys run tests first and wait for approval in the `production` environment.
- **License.** Apache 2.0. Earlier commits were licensed under FSL-1.1-ALv2.

### Pull requests

- [#38](https://github.com/eisoptric/MCP-gateway-backend/pull/38) Drop the audit source trigger, finish auth and gateway follow-ups
- [#37](https://github.com/eisoptric/MCP-gateway-backend/pull/37) Fix the known issues: gateway races, upstream sessions, sign-in, policies, activity paging
- [#36](https://github.com/eisoptric/MCP-gateway-backend/pull/36) Set GOOGLE_CLOUD_PROJECT so request logs carry their trace
- [#35](https://github.com/eisoptric/MCP-gateway-backend/pull/35) Keep approvals a KMS outage stopped, settle stuck claims, and check uptime for free
- [#34](https://github.com/eisoptric/MCP-gateway-backend/pull/34) Review follow-ups, /health and /status, and a domain model for approvals
- [#33](https://github.com/eisoptric/MCP-gateway-backend/pull/33) Follow the rename to MCP-gateway-backend and MCP-gateway-frontend
- [#32](https://github.com/eisoptric/MCP-gateway-backend/pull/32) Close fail-open paths in policy and approvals, bound resources, and add logging, CI checks and upgrades
- [#31](https://github.com/eisoptric/MCP-gateway-backend/pull/31) Filter and page the admin audit and usage views; report TOTP in the MFA status
- [#30](https://github.com/eisoptric/MCP-gateway-backend/pull/30) Bump pytest-asyncio from 1.4.1 to 1.4.1.post1
- [#24](https://github.com/eisoptric/MCP-gateway-backend/pull/24) Bump four Python packages and the GitHub Actions group
- [#23](https://github.com/eisoptric/MCP-gateway-backend/pull/23) Let admins meet the MFA requirement with a passkey or TOTP
- [#22](https://github.com/eisoptric/MCP-gateway-backend/pull/22) Fix findings from the 2026-11-08 security review
- [#18](https://github.com/eisoptric/MCP-gateway-backend/pull/18) Tech debt: shared limits, key cache, legacy password deadline
- [#17](https://github.com/eisoptric/MCP-gateway-backend/pull/17) Structured errors for denied and pending tool calls
- [#16](https://github.com/eisoptric/MCP-gateway-backend/pull/16) Require TOTP for organization admins
- [#15](https://github.com/eisoptric/MCP-gateway-backend/pull/15) Mark pq1 secrets as needing reconnect
- [#14](https://github.com/eisoptric/MCP-gateway-backend/pull/14) Block direct Cloud Run access
- [#13](https://github.com/eisoptric/MCP-gateway-backend/pull/13) Block deploy until tests pass
- [#12](https://github.com/eisoptric/MCP-gateway-backend/pull/12) Default deny when no policy applies
- [#1](https://github.com/eisoptric/MCP-gateway-backend/pull/1) Require GATEWAY_KEM_SEED and accept the split login verifier

[0.1.0]: https://github.com/eisoptric/MCP-gateway-backend/releases/tag/v0.1.0
