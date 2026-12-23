<div align="center">

# MCP Gateway Backend

**The API of MCP Gateway, a gateway you host yourself that decides what AI agents may do.**

Agents call one MCP endpoint. The gateway shows each agent only its tool set, checks every call against policy, holds the sensitive ones for a person to approve, forwards the rest to the real MCP server with a sealed credential, and records each step.

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.12-3776AB.svg?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.162-009688.svg?logo=fastapi&logoColor=white)
[![Test](https://github.com/eisoptric/MCP-gateway-backend/actions/workflows/test.yml/badge.svg)](https://github.com/eisoptric/MCP-gateway-backend/actions/workflows/test.yml)

[Features](#features) · [Architecture](#architecture) · [Quick start](#quick-start) · [Policies](#policies-and-approvals) · [Security](#security) · [Configuration](#configuration) · [Deploy](#deploy) · [Known limitations](#known-limitations) · [Changelog](CHANGELOG.md) · [中文](README_ZH.md)

</div>

---

> [!NOTE]
> **There is no hosted service any more.** Eisoptric stopped its hosted MCP Gateway (`console.eisoptric.com` and `api.eisoptric.com`) in December 2026. The code stays open under Apache 2.0. To use it, run your own: start with [Quick start](#quick-start), then [Running it on your own server](#running-it-on-your-own-server).

## What it is

MCP Gateway sits between AI agents and the MCP servers they use. An agent connects to the gateway instead of to each server, signs in with OAuth, and sees only the tools its organization put in its tool set. Every call is evaluated before anything reaches the upstream server.

This repository is the API: a FastAPI app with Postgres, run with Docker or on Cloud Run. The web console, where people sign up, write policies and approve calls, is a separate repository ([MCP-gateway-frontend](https://github.com/eisoptric/MCP-gateway-frontend)), and so is the operator console ([MCP-gateway-ops](https://github.com/eisoptric/MCP-gateway-ops)). [eisoptric.com](https://eisoptric.com) describes the product. Workbench, the desktop agent, can be pointed at MCP Gateway like any other MCP client.

- **One endpoint per organization.** `POST /mcp` speaks MCP over HTTP (`initialize`, `tools/list`, `tools/call`). Each OAuth client that connects becomes an agent of the signed-in member.
- **Default deny.** A tool that has rules but no matching rule is denied. A tool no policy has a rule for follows the agent's tool set: approval if the item is marked for approval, otherwise allowed. Anything else is denied.
- **Approvals bound to the exact call.** An approval covers one set of arguments under one policy version. If either changes, the approval is invalidated.
- **Sealed credentials and content.** Upstream credentials are encrypted with per-tenant keys derived from Cloud KMS. Audit content is encrypted to keys the organization holds.

The control plane starts **empty**. The first start creates one default organization and nothing else: no users, agents, tools, MCP servers, policies or credentials. The first platform admin [signs up by email](#sign-up-as-the-platform-admin).

## Features

| | |
|---|---|
| **MCP gateway** | `POST /mcp` for JSON-RPC and `GET /mcp` for server-sent notifications, with `Mcp-Session-Id` sessions issued by the server. OAuth 2.1 with PKCE (`S256`) and dynamic client registration, scope `eisoptric.mcp`, discovered through `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`. |
| **Agents** | One agent per connected OAuth client and member (at most 25 per member, 5 per client). An agent exists only once a client has connected; `/agents` lists, edits and removes them. Each agent has one tool set. |
| **MCP servers** | Connect an upstream server by HTTPS URL on a host in the built-in list or one the organization's admins approved, with a static authorization header or OAuth (discovery, dynamic registration, token refresh). Its tools are discovered on connect and on refresh. |
| **Tool sets** | Named groups of discovered tools. A tool set item can be marked to always require approval. |
| **Policies** | Per-tool rules on argument values (`gt`, `gte`, `lt`, `lte`, `eq`, `ne`) with an `allow`, `approval` or `deny` decision. Validate, simulate and activate; optionally draft rules with a model you configure. |
| **Approvals** | Approval policies with a required count, group requirements, a self-approval switch, and expiry windows. Votes are recorded per member; the call runs at most once. |
| **Webhooks** | Signed `approval.granted`, `approval.rejected` and `approval.expired` events to an HTTPS endpoint, with retries and a delivery log ([`docs/webhooks.md`](docs/webhooks.md)). |
| **Organizations** | Members, invites, roles (`admin`, `operator`, `viewer`, `custom`), groups, and per-member mapping to agents and MCP servers. |
| **Credential vault** | ML-KEM-1024 and AES-256-GCM per tenant, keys derived from a Cloud KMS HMAC key. Secrets are written, never read back through the API. |
| **Activity** | An audit log of every step, with filtered JSON export. Tool arguments and upstream bodies are encrypted to the organization's ML-KEM payload key and its approved members' keys. |
| **Accounts** | Email and password, TOTP with backup codes, emailed codes, passkeys (WebAuthn), step-up re-authentication, password reset. |
| **Platform admin** | Onboard organizations, inspect members, agents, connections, MCP usage and the audit trail across tenants, without tool content. |

## Architecture

```mermaid
flowchart LR
  C["MCP client<br/><sub>an agent</sub>"] -- "OAuth bearer · /mcp" --> G
  F["Console<br/><sub>MCP-gateway-frontend</sub>"] -- "session token" --> API
  subgraph API["MCP Gateway Backend · FastAPI"]
    G["MCP Gateway"] --> P["Policy engine"]
    P --> A["Approvals"]
    A --> E["Executor"]
    E --> L["Audit log"]
    V["Credential vault"] --> E
  end
  E -- "HTTPS" --> U["Upstream MCP servers"]
  API --> DB[("Postgres")]
  V -- "MAC sign" --> K["Cloud KMS"]
```

### Execution loop

**Run → Agent → Tool → Policy → Approval → Execute → Audit**

| Step | What happens | Code |
|---|---|---|
| **Run** | A `tools/call` opens a run and an action. An agent resubmitting an approved call sets `gatewayRunId`, which every exposed tool schema carries, to the run id from the `approval_pending` error (`-32001`). | `features/mcp/gateway`, `features/execution/runs` |
| **Agent** | The bearer token resolves to a member and an OAuth client, and the client to an agent the member owns. | `features/identity/oauth`, `features/agent` |
| **Tool** | Only active tools in the agent's tool set are listed or callable. Anything else is refused. | `features/tooling` |
| **Policy** | Every active policy that applies to the agent gives an opinion on the tool and its arguments. The most restrictive one wins. | `features/policy` |
| **Approval** | `approval_required` creates a pending approval bound to a keyed digest of the arguments, the policy version and the approval policy version. | `features/execution/approvals` |
| **Execute** | Once approved (or allowed), the call is claimed atomically and sent to the upstream MCP server with its credential from the vault. | `features/mcp/servers`, `features/credentials` |
| **Audit** | Each step (`tool_requested`, `policy_evaluated`, `approval_requested`, `approval_granted`, `execution_claimed`, `tool_executed`, …) is written to the audit log. | `features/execution/activity` |

Agent wallets and x402 payments were part of this loop earlier. Migration `039_drop_wallets_x402` removed them.

### Layout

Code is grouped by feature, then by function. Each function keeps its own `models/`, `services/`, and `controllers/`.

```
app/
  main.py          app, middleware and router mounts
  core/            settings, ids, enums, security headers, origin auth, rate limits
  db/              engine and bootstrap seed
  models/          ORM registry (`from app.models import …`)
  schemas.py       shared request and response models
  shared/          cross-feature association tables, pagination, runtime checks
  cli/             one-off maintenance commands (`python -m app.cli.pq1`)
  features/
    identity/      auth (sessions, MFA, passkeys), oauth (the MCP authorization server)
    organization/  org: members, invites, groups, mapping
    platform/      admin
    agent/         agents
    mcp/           servers, oauth (upstream sign-in), gateway (the gateway)
    policy/        policies, policy graph, model-drafted rules
    execution/     runs, approvals, activity (audit, payload keys)
    tooling/       tools, tool sets
    credentials/   vault
    webhooks/      endpoints, deliveries, background worker
```

`app/main.py` mounts each function router directly from `controllers/`. Postgres schema changes are Alembic migrations in `alembic/versions/`.

## Quick start

This runs the API and Postgres on your own computer. You also need the console, which is a [separate repository](https://github.com/eisoptric/MCP-gateway-frontend).

### Requirements

- Docker with Compose, for Postgres 16 and the API.
- A Google Cloud project with a Cloud KMS HMAC key, and Google credentials that may sign with it. On startup the API derives tenant keys through KMS (`GATEWAY_KMS_KEY`) and stops if it cannot. There is no local substitute: only the test suite runs without KMS, with a fixed key.
- A [Resend](https://resend.com) API key and a sender address on a domain verified there. Sign-up, invites and password resets send their codes by email, and nothing prints a code to the log.

### Create the KMS key

```bash
PROJECT_ID=your-gcp-project
REGION=asia-east1

gcloud services enable cloudkms.googleapis.com --project "$PROJECT_ID"
gcloud kms keyrings create gateway --location "$REGION" --project "$PROJECT_ID"
gcloud kms keys create kem-root --keyring gateway --location "$REGION" --project "$PROJECT_ID" \
  --purpose mac --default-algorithm hmac-sha256

# Credentials the API container will use, and the right to sign with the key.
gcloud kms keys add-iam-policy-binding kem-root --keyring gateway --location "$REGION" --project "$PROJECT_ID" \
  --member user:you@example.com --role roles/cloudkms.signerVerifier
gcloud auth application-default login
```

`GATEWAY_KMS_KEY` is then `projects/your-gcp-project/locations/asia-east1/keyRings/gateway/cryptoKeys/kem-root/cryptoKeyVersions/1`. Keep this key: without it, nothing sealed in the database can be opened again.

Compose does not pass Google credentials to the container. Mount them with a `docker-compose.override.yml` next to `docker-compose.yml`:

```yaml
services:
  api:
    environment:
      GOOGLE_APPLICATION_CREDENTIALS: /run/secrets/gcp.json
    volumes:
      - ~/.config/gcloud/application_default_credentials.json:/run/secrets/gcp.json:ro
```

The container runs as uid 10001, so on Linux that file must be readable by it. A service account key file works the same way.

### Run

```bash
cp .env.example .env
```

Fill in `.env`:

| Variable | Value |
|---|---|
| `POSTGRES_PASSWORD` | for example the output of `openssl rand -hex 16`. Compose refuses to start without it. |
| `SEED_USER_EMAIL` | the address you will sign up with |
| `GATEWAY_KMS_KEY` | the key version name from above (not in `.env.example`, add it) |
| `RESEND_API_KEY`, `RESEND_FROM` | from Resend (not in `.env.example`, add them) |

```bash
docker compose up --build
```

- API: http://localhost:8000
- Docs: http://localhost:8000/docs (closed on Cloud Run, or anywhere with `EXPOSE_API_DOCS=false`)
- Health: `GET /health` answers `{"status":"ok"}` while the process is serving and checks nothing else, so a probe never fails because a dependency does. `GET /status` reports each service (API and database); it always answers 200 and the result is in the body, reused for five seconds. `GET /status/history` returns each service's uptime per day for the last 90 days: the worker checks every service once a minute (the API through its public address) and counts the result into that day's row in `status_days`. The console's public `/status` page draws both
- Postgres: 127.0.0.1:5433 (user `gateway`, password `POSTGRES_PASSWORD`)

Postgres listens on 127.0.0.1 only. The API container runs as an unprivileged user (uid 10001), mounts the working tree and reloads on change. It applies migrations on start, unless `RUN_MIGRATIONS=false`.

### Sign up as the platform admin

Start the console against this API, in another terminal:

```bash
git clone https://github.com/eisoptric/MCP-gateway-frontend.git
cd MCP-gateway-frontend
npm ci
API_URL=http://localhost:8000 NEXT_PUBLIC_WS_URL=http://localhost:8000 npm run dev
```

Open http://localhost:3000/register and sign up at `SEED_USER_EMAIL`. The emailed code proves the address, and the account becomes the platform admin if the platform has none yet. No admin password is ever configured.

The console then asks for a passkey or an authenticator app. Choose the authenticator app on `localhost`: when an agent signs in, the passkey step needs a console on `https://` (see [Self-hosting](#self-hosting)).

### Running it on your own server

`docker-compose.yml` is for development: it mounts the source and reloads on change. On a server, build the image and run it behind a reverse proxy that terminates TLS. Agents and OAuth providers need an `https://` address they can reach.

```bash
docker build -t mcp-gateway-backend .
docker run -d -p 127.0.0.1:8000:8000 --env-file prod.env \
  -v /path/to/gcp.json:/run/secrets/gcp.json:ro mcp-gateway-backend
```

`prod.env` needs these, with your own addresses:

| Variable | Value |
|---|---|
| `DATABASE_URL` | `postgresql+asyncpg://USER:PASSWORD@HOST:5432/DATABASE` |
| `GATEWAY_KMS_KEY`, `GOOGLE_APPLICATION_CREDENTIALS` | the key version, and `/run/secrets/gcp.json` |
| `RESEND_API_KEY`, `RESEND_FROM`, `SEED_USER_EMAIL` | as in the quick start |
| `PUBLIC_WS_URL` | the API's public origin, for example `https://api.example.com` |
| `CORS_ORIGINS` | your consoles, the customer console first: `https://console.example.com,https://ops.example.com`. Links in emails use the first one. |
| `WEBAUTHN_RP_ID` | the parent domain, for example `example.com`, if one passkey should work on both consoles |
| `EXPOSE_API_DOCS` | `false` |

The proxy must set `X-Forwarded-Proto: https`, which is what makes the session cookie `Secure`, and add the client's address to `X-Forwarded-For`, which the rate limits use. It must also pass server-sent events on `GET /mcp` through without buffering. One container runs the worker itself (`GATEWAY_EMBED_WORKER`), so no scheduler is needed.

To let people connect GitHub's or Google's MCP servers, register your own OAuth apps with the callback `${PUBLIC_WS_URL}/mcp-servers/oauth/callback` and set `GATEWAY_GITHUB_OAUTH_CLIENT_ID` / `_SECRET` and `GATEWAY_GOOGLE_OAUTH_CLIENT_ID` / `_SECRET`.

For Cloud Run and Cloud SQL, see [Deploy](#deploy).

## Auth and API

The console and the agent sign-in page hash the password in the browser and send only a login verifier (`v2.` and 64 hex digits), so `/auth/login` answers `401` to the plain password of an account made there. For scripts, compute the same verifier. This runs in the API container, which has the libraries, and expects `SEED_USER_EMAIL` and `YOUR_PASSWORD` in your shell:

```bash
VERIFIER=$(docker compose exec -T api python - "$SEED_USER_EMAIL" "$YOUR_PASSWORD" <<'PY'
import sys
from hashlib import sha256
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

email, password = sys.argv[1].strip().lower(), sys.argv[2]
salt = sha256(b"eisoptric-argon2-salt-v1\n" + email.encode()).digest()
master = hash_secret_raw(password.encode(), salt, 2, 19456, 1, 64, Type.ID)
print("v2." + HKDF(SHA256(), 32, bytes(32), b"eisoptric-login-v2").derive(master).hex())
PY
)

TOKEN=$(curl -s -X POST localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$SEED_USER_EMAIL\",\"password\":\"$VERIFIER\"}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -s localhost:8000/auth/me -H "Authorization: Bearer $TOKEN"
```

This prints a token only while the account has no second factor. After that, finish the sign-in as described below.

The API accepts the session token as `Authorization: Bearer` or as the `eisoptric_session` cookie the console uses. `/auth/login` is limited to 20 attempts per address and 10 per account in 10 minutes.

**Admins need a passkey or TOTP first.** A platform admin, or an organization admin (`team.write`), with neither a passkey nor an authenticator app gets `403 MFA setup is required` from every route except `/auth/me`, `/auth/logout`, `/auth/mfa…`, `/auth/totp…`, `/auth/passkeys…`, `/auth/reauth…` and the health checks. Either one is enough. A passkey is added from the console (`/mfa`), because it needs a browser. An authenticator app can be set up with the session token:

```bash
curl -s -X POST localhost:8000/auth/totp/setup -H "Authorization: Bearer $TOKEN"
# Add the returned otpauth_url to an authenticator app and keep the backup codes, then:
curl -s -X POST localhost:8000/auth/totp/confirm \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"code":"123456"}'
```

From then on (and for any account with a second factor) `/auth/login` returns `mfa_required` with a `challenge` and `methods`. When `methods` contains `totp`, finish with `POST /auth/login/totp` and `{"challenge": …, "code": …}`. The other methods are `email` (a code sent through Resend, `POST /auth/login/email`) and `passkey` (`POST /auth/login/passkey/options`, then `POST /auth/login/passkey`). For an admin who holds a passkey, `POST /auth/login/email` does not finish the sign-in: it answers `mfa_required` again with the same `challenge` and the methods still required.

The agent sign-in page (`/oauth/authorize`) accepts the same factors. A passkey is bound to the console's origin, so that page links to `/connect-passkey` on the first `https://` origin in `CORS_ORIGINS`, which asks for the passkey and posts the answer to `POST /oauth/login/passkey`.

Other account routes: self sign-up with an emailed code (`/auth/register/code`, `/auth/register`), `/auth/forgot-password` and `/auth/reset-password`, `/auth/passkeys`, `/auth/reauth`, and `PATCH /auth/password`.

## Organizations and roles

The organization is the tenant. Users belong to one organization as employees, with per-organization access:

- `agents` / `policies` / `approvals` / `team` → `none` | `read` | `write`
- Roles: `admin`, `operator`, `viewer`, or `custom`

| Role | agents | policies | approvals | team |
|---|---|---|---|---|
| `admin` | write | write | write | write |
| `operator` | write | read | write | none |
| `viewer` | read | read | read | none |
| `custom` | chosen per member | | | |

```bash
curl -s localhost:8000/org -H "Authorization: Bearer $TOKEN"
curl -s localhost:8000/org/members -H "Authorization: Bearer $TOKEN"
curl -s -X POST localhost:8000/org/invites \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"ops@example.com","name":"Ops","role":"operator"}'
```

The invite link is emailed to the invitee, which needs `RESEND_API_KEY` and `RESEND_FROM`; without them the invite answers 503. The response includes the one-time `token` only in local development (`IN_PROCESS_RUNTIME=true` without `K_SERVICE`). The member sets a password with `POST /auth/accept-invite`. Only organizations of kind `organization` can invite; personal accounts cannot (`403`). Choose a team account when you sign up in the console, or send `organization` with `/auth/register`. An organization must keep at least one admin (`team.write`).

An invite, and `PATCH /org/members/{employee_id}`, can also limit a member to chosen agents and MCP servers. Groups (`/org/groups`) collect members for approval requirements.

### Platform admin

The account that signed up at `SEED_USER_EMAIL` is the platform admin (`is_platform_admin`). The operator console ([MCP-gateway-ops](https://github.com/eisoptric/MCP-gateway-ops)) uses these endpoints to onboard tenants and inspect the fleet:

```bash
curl -s localhost:8000/admin/stats -H "Authorization: Bearer $TOKEN"
curl -s localhost:8000/admin/orgs -H "Authorization: Bearer $TOKEN"
curl -s -X POST localhost:8000/admin/orgs \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Acme","kind":"organization","admin_email":"admin@example.com","admin_name":"Acme Admin"}'
curl -s localhost:8000/admin/users -H "Authorization: Bearer $TOKEN"
```

The new admin is emailed a code to choose a password, so this needs Resend too. Without `kind` the account is a personal one, which cannot add members. `admin_password` is read only with `IN_PROCESS_RUNTIME=true` (tests). Onboarding also creates the organization's default policy. Admin audit views (`/admin/audit`) never include tool arguments or upstream bodies.

## MCP gateway and connectors

### Connecting an agent

An MCP client is given the API's `/mcp` URL. On its first request it gets `401` with a `WWW-Authenticate` header pointing at the protected-resource metadata, registers itself at `/oauth/register`, and sends the member through `/oauth/authorize` (sign-in and consent pages served by this API) to obtain a token. Metadata, links and callback URLs come from `PUBLIC_WS_URL`, never from the request's `Host` header.

On `initialize` the client becomes an agent owned by that member. Reconnecting with the same OAuth client ID reuses its agent. A new client ID creates a separate agent whose tools must be assigned in the console, even when the registered name or callback host matches. `tools/list` returns the agent's tool set; `tools/call` runs the [execution loop](#execution-loop).

### Upstream MCP servers

```bash
curl -s -X POST localhost:8000/mcp-servers \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Context7","endpoint":"https://mcp.context7.com/mcp"}'
```

Connecting, refreshing and removing a server needs `team.write`. The endpoint must be HTTPS on port 443 with no credentials in the URL, on an approved host, and every address it resolves to must be public. A host is approved when it is in `ALLOWED_MCP_HOSTS` (`app/features/mcp/servers/services/mcp_endpoint.py`), which covers the marketplace for every organization, or when the organization's admins approved it. A server that asks for OAuth is connected with `POST /mcp-servers/oauth/start`: the gateway discovers its authorization server, registers a client when it can, and finishes at `${PUBLIC_WS_URL}/mcp-servers/oauth/callback`. GitHub (`api.githubcopilot.com`) and Google (`*.googleapis.com`) use OAuth apps you register yourself, from `GATEWAY_GITHUB_OAUTH_CLIENT_ID` / `_SECRET` and `GATEWAY_GOOGLE_OAUTH_CLIENT_ID` / `_SECRET`. Every URL the server's metadata points to gets the same HTTPS and public-address checks. Tokens are refreshed when they expire or the server rejects them.

Admins (`team.write`) manage their organization's hosts at `/mcp-servers/allowed-hosts`. `GET` lists them, with how many connections use each, and also returns the built-in list (`team.read` is enough). `POST {"host": "mcp.example.com"}` takes a bare host or an HTTPS URL. It needs a sign-in from the last 10 minutes and refuses IP addresses, wildcards, internal names (`localhost`, `.internal`, `.local` and the like) and names that resolve to a non-public address. An organization can approve up to 50 hosts. `DELETE /mcp-servers/allowed-hosts/{id}` removes one. Every check reads the organization's list again, so a removed host stops connects, refreshes and tool calls at once. Adding and removing a host are recorded in the change log (`mcp_host_added`, `mcp_host_removed`).

Discovered tools appear under `/tools`. Group them with `/tool-sets` and assign a tool set to each agent.

## Policies and approvals

### Policies

A policy is a list of rules. Each rule names a tool, optional conditions on its arguments, and a decision: `allow`, `approval` or `deny`. Conditions compare an argument with `gt`, `gte`, `lt`, `lte`, `eq` or `ne` (`>`, `<=`, `==` and the like are accepted too), joined by AND. A policy applies to every agent in the organization, or to the agents it names, while its status is `active`.

How a decision is reached:

1. Inside a list policy the first matching rule by position decides. Inside a graph policy (one with `definition.nodes`) the most restrictive matching rule decides.
2. A policy that has rules for the tool but no match says `deny`.
3. Across policies the most restrictive opinion wins: `deny` over `approval_required` over `allow`. Positions are never compared across policies.
4. When no applicable policy has a rule for the tool, the agent's tool set decides: `approval_required` if the tool's item is marked for approval, otherwise `allow`. The tool set is read on every call, so changing it applies to the next call and to the check before an approved call runs.
5. Otherwise, with no applicable policy at all, the call is denied, unless `POLICY_DEFAULT_DENY=false`; with applicable policies that have no rule for the tool, it is denied.

A tool set item marked for approval requires approval whatever the policy says. The default policy created at onboarding allows tools whose permissions are read-only and requires approval for `write`, `admin` and `mutate`; connecting a server adds rules for its new tools to it. Existing organizations are not rewritten. The default policy can be paused or deleted like any other; once it is deleted, nothing recreates it, and tools without a policy rule follow the agent's tool set.

`/policies/{id}/validate`, `/simulate` and `/activate` check a policy before it takes effect. `/policies/generate` and `/policies/{id}/optimize` (each also as `/stream`) ask Claude (`POLICY_LLM_MODEL`, authenticated via Anthropic Workload Identity Federation with no static API key) to propose one rule per tool. The model cannot activate a policy, tools it does not classify stay denied, and the routes are limited to 20 calls per member and 60 per organization per hour.

### Approvals

An approval policy (`/org/approval-policies`) sets how many approvals a request needs, which groups must supply them (each vote fills at most one group seat), whether the requester may approve their own request, and how long a request stays pending and how long an approved call may be resubmitted. Organization defaults are in `/org/approval-window`: 1,440 minutes each, from 1 minute to 7 days.

Rules the code enforces:

- **One vote per member.** Only active members of the required groups may vote. Without an approval policy, the requester cannot approve their own request when another approver exists.
- **Bound to the call.** Before running, the arguments are checked against the approved digest and the policy is evaluated again. Changed arguments, a changed policy version or a changed approval policy invalidate the approval (`409`). A policy that now denies rejects it.
- **At most once.** Approval moves out of pending with a conditional update, and execution is claimed and committed before the upstream call. If something fails after the upstream ran, the outcome is recorded as uncertain and not retried automatically.
- **Expiry.** A worker in the API process (`GATEWAY_EMBED_WORKER`) checks every 5 seconds, expires due approvals and delivers webhooks. On Cloud Run the worker is its own service, which Cloud Scheduler wakes once a minute instead (`GATEWAY_WORKER_TICK`).

Reviewers use `GET /approvals` and `POST /approvals/{id}/approve`, `/reject` or `/cancel`. The agent learns the outcome from a webhook or by calling the same tool again with the same arguments and `gatewayRunId`.

## Billing

There are no plans, prices or billing routes. Every account has every feature; personal accounts and team organizations differ only in whether they have members, invites and groups.

Agent wallets and x402 payments were removed earlier (migration `039_drop_wallets_x402`), and the unused plan, subscription and placeholder payment routes were retired in `068_retire_plans_and_saturn`.

If the project helps you, you can support it through [GitHub Sponsors](https://github.com/sponsors/eisoptric).

## Configuration

Settings come from the environment (or `.env`); see `.env.example`. App settings, from `app/core/config.py`:

| Variable | Default | Effect |
|---|---|---|
| `DATABASE_URL` | `postgresql+asyncpg://gateway:gateway@localhost:5432/gateway` | Database. Compose sets it from `POSTGRES_PASSWORD`. |
| `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` | `5` / `10` | Connections each process keeps, and how many more it may open under load. Instances × the sum must stay under the database's connection limit. |
| `DB_POOL_TIMEOUT` | `10` | Seconds a request waits for a free connection before it fails |
| `DB_POOL_RECYCLE` | `1800` | Seconds before a pooled connection is replaced |
| `DB_COMMAND_TIMEOUT` | `60` | Seconds one statement may run. `0` turns the limit off. |
| `LOG_LEVEL` | `INFO` | Lowest level written to stdout |
| `LOG_FORMAT` | `json` on Cloud Run, `text` elsewhere | One JSON object per line with `severity`, `request_id` and the Cloud Trace id, or plain text. Each request is logged once with method, path, status and duration; the query string is never logged. |
| `DEFAULT_ORG_ID` | `org_default` | ID of the bootstrap organization |
| `DEFAULT_ACTOR_ID` | `user_operator` | ID of the platform admin in a database seeded before sign-up promotion |
| `SEED_USER_EMAIL` | empty | An email sign-up at this address becomes the first platform admin, only while the platform has none. Empty: no one is promoted. |
| `SKIP_DB_BOOTSTRAP` | `false` | `true` skips seeding and the startup database work |
| `SESSION_TTL_DAYS` | `7` | Session lifetime; a session also ends after 24 hours without a request |
| `WEBAUTHN_RP_ID` | empty (the deploy workflow sets `eisoptric.com`) | Passkey relying party. Empty: each trusted origin's own host, so a passkey works only where it was added. A parent domain lets one passkey work on every trusted origin under it (the console and ops). Changing it invalidates existing passkeys. |
| `CORS_ORIGINS` | `http://localhost:3000,http://localhost:3001,https://console.eisoptric.com,https://ops.eisoptric.com` | Allowed browser origins, also trusted for cookie requests and passkeys. Set it to your own consoles. The first `https://` origin is also where links in emails and the passkey step of an agent's sign-in go; with none, they go to `https://console.eisoptric.com`, which is closed. |
| `IN_PROCESS_RUNTIME` | `false` | Local development and tests only: executes runs in process, keeps rate limits and MCP sessions in memory, returns invite tokens |
| `POLICY_DEFAULT_DENY` | `true` | Deny a call when no policy applies |
| `GATEWAY_EMBED_WORKER` | `true` | Run the approval-expiry and webhook worker in the API process |
| `GATEWAY_WORKER_TICK` | `false` | Serve `POST /internal/worker/tick`, which runs the worker once, for a scheduler to call (Cloud Run sets it on `gateway-worker` only) |
| `GATEWAY_SECRET_PROJECT` | empty | Google Cloud project for Secret Manager; empty keeps sealed secrets in the database |
| `RESEND_API_KEY` / `RESEND_FROM` | empty | Email delivery for invites, codes and notices |
| `POLICY_LLM_MODEL` / `ANTHROPIC_ORGANIZATION_ID` / `ANTHROPIC_FEDERATION_RULE_ID` / `ANTHROPIC_SERVICE_ACCOUNT_ID` / `ANTHROPIC_WORKSPACE_ID` / `ANTHROPIC_AUDIENCE` | empty (`ANTHROPIC_AUDIENCE` defaults to `https://api.anthropic.com`) | Claude model and Anthropic Workload Identity Federation settings for drafted policy rules (exchanges an OIDC identity token at `/v1/oauth/token`, no API key). The token comes from the metadata server on Cloud Run, elsewhere from `ANTHROPIC_IDENTITY_TOKEN_FILE` or `ANTHROPIC_IDENTITY_TOKEN` |
| `LEGACY_PASSWORD_UNTIL` | empty | ISO date until which legacy (pre-argon2) passwords still work. Empty means they never do. While it is in the future, every failed sign-in also sends the legacy proofs, the raw password included, so set it only for a deployment that still has accounts from before 2026-10-16 |

Addresses, keys and deployment, from the same file. The process environment wins over `.env`:

| Variable | Default | Effect |
|---|---|---|
| `GATEWAY_KMS_KEY` | none, required | Full `…/cryptoKeyVersions/N` name of the Cloud KMS MAC key that tenant keys are derived from |
| `PUBLIC_WS_URL` | the request's base URL locally; required on Cloud Run | Public origin for OAuth metadata, links and callbacks (`wss://` and `ws://` map to `https://` and `http://`) |
| `GATEWAY_GITHUB_OAUTH_CLIENT_ID` / `_SECRET` | unset | OAuth app for GitHub's MCP server |
| `GATEWAY_GOOGLE_OAUTH_CLIENT_ID` / `_SECRET` | unset | OAuth client for Google's MCP servers |
| `ORIGIN_AUTH_SECRET` | unset | Shared secret every request except `/health` must carry; required on Cloud Run |
| `ORIGIN_AUTH_SECRET_PREVIOUS` | unset | Also accepted during a rotation |
| `CONSOLE_PROXY_SECRET` | unset | Shared with the console; with it the API keys rate limits on the browser address the console forwards (`X-Eisoptric-Client-IP`) |
| `CONSOLE_PROXY_SECRET_PREVIOUS` | unset | Also accepted during a rotation |
| `MCP_OAUTH_COOKIE_DOMAIN` | derived | Domain for the cookie that binds an MCP sign-in to the browser that started it; by default the parent domain the console and API share |
| `GATEWAY_REQUIRE_BOUND_SECRETS` | unset | `true` refuses vault values sealed before they were bound to their entry (`pq2.`); set it after a reseal |
| `ORIGIN_AUTH_HEADER` | `X-Eisoptric-Origin-Auth` | Header that carries it |
| `EXPOSE_API_DOCS` | `true` | `false` closes `/docs`, `/redoc` and `/openapi.json`; always closed on Cloud Run |
| `GOOGLE_CLOUD_PROJECT` | unset | Project name for the Cloud Trace id in the JSON log |
| `K_SERVICE` | set by Cloud Run | Marks production: docs closed, origin auth and `PUBLIC_WS_URL` required, cookies always `Secure`, no invite tokens in responses |

The container also reads:

| Variable | Default | Effect |
|---|---|---|
| `RUN_MIGRATIONS` | `true` | `false` skips `alembic upgrade head` on container start (the deploy workflow can run it in a Cloud Run Job instead) |
| `MIGRATION_LOCK_WAIT` | `300s` | How long a migration waits for another runner's advisory lock |

## Security

This section says what the code does. [`infra/gcp/README.md`](infra/gcp/README.md) covers the deployment side: identities, Cloud SQL and ingress.

### Accounts and sessions

- **Passwords** are stored as Argon2id hashes (time cost 2, 19 MiB memory, parallelism 1) and must be at least 8 characters. The OAuth sign-in page hashes the password in the browser with a vendored Argon2 build before sending it. An unknown email costs the same time as a wrong password. Accounts that still have a legacy (pre-argon2) PBKDF2 hash can sign in until `LEGACY_PASSWORD_UNTIL`, and must reset their password after it.
- **Sessions** are random tokens stored only as SHA-256 hashes. They expire after `SESSION_TTL_DAYS` or 24 hours idle. The cookie is `HttpOnly`, `SameSite=Lax` and `Secure` everywhere except plain-HTTP local runs. A state change authenticated by cookie must come from a trusted origin.
- **MFA.** TOTP (RFC 6238, 6 digits, each code accepted once, 5 attempts then a 15-minute lockout) with 8 backup codes stored as hashes; the TOTP secret is sealed in the vault. Emailed codes, offered only when TOTP is off. Passkeys through WebAuthn. Admins must have a passkey or TOTP, and an emailed code alone never signs in an admin who has one.
- **Step-up.** Changing the account email, turning off emailed codes and deleting a passkey need a sign-in within the last 10 minutes (`/auth/reauth`).

### Credential vault

Credentials and upstream OAuth tokens are sealed with ML-KEM-1024 and AES-256-GCM. Each organization, and each user for personal secrets, has its own key, derived from a MAC computed by Cloud KMS over a labeled string. The root key never leaves KMS, one tenant's key does not open another's ciphertext, and a copy of the database or of the process does not contain the root. Sealed secrets live in the database, or in Secret Manager under per-tenant hashed names when `GATEWAY_SECRET_PROJECT` is set. `GET /org/credentials/secrets` always answers 403: secrets go in, they do not come out.

### Audit content

Tool arguments, raw requests and upstream responses in the audit log are encrypted to the organization's ML-KEM-1024 payload key and to the keys of approved members. The server encapsulates a data key to each public key and discards it; it never stores or accepts an organization private key, a member private key or a recovery key (`/org/payload-keys`). If no key is registered, that content is not stored. Platform admin responses never receive it. When an organization has no payload key, the arguments a pending approval will run are sealed with a per-organization key derived from KMS instead, and the digest that binds an approval to them is an HMAC with a KMS-derived key, so a database copy cannot be used to confirm guesses such as an amount. The result an approved call keeps for replays is sealed the same way; `python -m app.cli.seal_results --apply` seals the ones older versions stored readable.

Changes to the rules are recorded too: creating, editing, activating, pausing or deleting a policy, changing a tool set or assigning one to an agent, inviting a member or changing their role, status or assignments, and removing an agent or MCP server. `GET /activity/changes` lists them for members with team access. These records hold ids, names and before/after states, never tool content.

### Network exposure

- **Outbound.** MCP endpoints and every URL their OAuth metadata names must be HTTPS on port 443, without credentials, not an IP literal or a metadata host, and resolve only to public addresses. MCP endpoints must also be on the allowlist. Webhook destinations are HTTPS on the standard port.
- **Inbound.** On Cloud Run every request except `/health` must carry `ORIGIN_AUTH_SECRET`, so only the edge proxy can reach the service. The worker's `/internal/worker/tick` is exempt where `GATEWAY_WORKER_TICK` is on; Cloud Run IAM guards it. Outside Cloud Run the check is on only when you set the secret. `/health` says only that the process is up. (`/healthz` is the same route under its older name; Cloud Run reserves that path and never passes it on.)
- **Client addresses.** uvicorn does not trust `X-Forwarded-*` from any peer but 127.0.0.1. Rate limits use `CF-Connecting-IP` only when origin auth proves the request came through Cloudflare, otherwise the rightmost `X-Forwarded-For` entry.
- **Rate limits** are counted in Postgres (`shared_keys`, which also holds MCP sessions, sign-in marks and refresh locks; instances pass session notices over `LISTEN`/`NOTIFY`) and fail closed: if the database cannot be reached, limited routes refuse the request.
- **Request size.** A request body over 4 MiB is refused, and over 64 KiB on the sign-in and OAuth routes, before any handler reads it.
- **Headers.** Every response carries a restrictive Content-Security-Policy (`default-src 'none'` for the API, a per-request nonce for the OAuth pages), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer` and a Permissions-Policy; HTTPS responses add HSTS. Unhandled errors return a generic 500.
- **Local.** Compose binds Postgres to 127.0.0.1 and requires a password.

## Tests

Python 3.12.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
pytest
```

Tests run against in-memory SQLite with `IN_PROCESS_RUNTIME=true` and a fixed local vault key, so they need no Postgres, KMS or network. The race and `NOTIFY` tests in `tests/test_shared_store.py` run only when `SHARED_STORE_POSTGRES_URL` names a scratch Postgres database. Pytest loads a local catalog fixture (`tests/catalog.py`) so the execution-loop tests do not depend on production seed data. DNS for MCP endpoints is stubbed to a public address.

The [Test workflow](.github/workflows/test.yml) runs on every push to `main` and every pull request: gitleaks over the tree and the full history (the binary checked against a pinned SHA-256), then the hashed install, `ruff check`, `pip-audit` on the production lock, and `pytest`. A second job applies every migration to PostgreSQL 16, then reverses and reapplies the newest one. A third builds the production image and imports the application inside it, without pushing anything. How migrations are written is in [`docs/migrations.md`](docs/migrations.md).

## Dependencies and supply chain

| File | Contents |
|---|---|
| `requirements.in` | direct production dependencies, pinned with `==` |
| `requirements-dev.in` | test-only additions (pytest, pytest-asyncio, aiosqlite) |
| `requirements.txt` | full production lock with hashes, installed in the image |
| `requirements-dev.txt` | production lock plus test tools, with hashes, installed in CI |

Everything installs with `--require-hashes`, so any package, direct or transitive, must match a hash in the lock. The image installs wheels only (`--only-binary=:all:`), so no package runs `setup.py` at build time, and it never contains the test tools. To add or bump a package, edit the `.in` file and regenerate both locks with the `uv pip compile` commands at the top of `requirements.in`; they exclude releases newer than a date about two weeks back. Commit the `.in` and `.txt` files together.

- The base image `python:3.12-slim` is pinned by digest. Every GitHub Action is pinned to a commit SHA.
- Dependabot proposes weekly updates for pip, GitHub Actions and the Docker base image.
- Vendored third-party files are listed with their versions and hashes in [`docs/vendored-assets.md`](docs/vendored-assets.md), and a test fails if one changes without the table.

## Deploy

[`infra/gcp/README.md`](infra/gcp/README.md) describes the Cloud Run setup that Eisoptric's hosted service used: Cloud Run and Cloud SQL, with Cloud KMS for the vault. It covers the one-time setup, every deploy variable, the hardening runbooks (runtime service account, migration job, ingress), and how to stop and start the service.

The [deploy workflow](.github/workflows/deploy-cloud-run.yml) runs only when you start it (**Actions → Deploy Backend to Cloud Run → Run workflow**, on `main`). Pushing to `main` does not deploy. It runs the Test workflow, then deploys through the `production` environment, one deploy at a time.

To use it for your own project, first change the addresses written into the workflow: `PUBLIC_WS_URL`, `CORS_ORIGINS` and `WEBAUTHN_RP_ID` are set to `eisoptric.com` there.

## Known limitations

These are known as of [0.1.0](CHANGELOG.md) and not yet fixed.

### Accounts and sign-in

- Reset and email codes are 6 digits. Guesses are capped per code and per address, but anyone who knows an account's email can request a new reset code, and the new code replaces the one the owner is holding. Fixing that needs a different reset flow.
- A passkey that cannot do user verification cannot be used for step-up.
- Reuse of an OAuth authorization code is detected for about a day, because used codes are forgotten after that.
- The addresses an account has signed in from, which relax some limits, are kept in `shared_keys` for 30 days and are forgotten if that table is emptied.

### Gateway

- When a client reconnects, the stream it left behind is not told that the session closed. That stream ends when the client disconnects.
- Two organizations that use exactly the same upstream credentials share one upstream MCP session, because upstream they are the same identity.
- A new client takes a lock on the user's row while its agent is created. That lock has no timeout.

### Policies, approvals and audit

- Editing an active policy moves it back to draft, and its limits do not apply until it is activated again.
- `/approvals` and `/activity` are not narrowed by per-member agent mappings. Applying that filter as is would hide requests from approvers outside the mapping.
- A platform admin can create a member with the admin role, and that admin's first payload key is approved automatically.
- `audit_logs` and `webhook_deliveries` have no retention limit. Each upstream result can be up to 4 MB and is stored twice.
- Each audit record encapsulates its data key separately to every approved member's key. At 50 members that costs about 1 ms of CPU, but the envelope is about 78 KiB. Making it smaller would change who can open records later, so it stays as it is.

### Self-hosting

The code still names Eisoptric's own addresses in a few places that no setting changes:

- The `approval_url` in an `approval_pending` error is always `https://console.eisoptric.com/approvals/…` (`app/features/mcp/gateway/services/agent_messages.py`). Tell approvers to open **Approve** in your own console.
- The agent sign-in page links to the terms and privacy pages on `eisoptric.com` (`legal_links` in `app/features/identity/oauth/controllers/oauth_pages.py`).
- Emails and the sign-in pages carry the Eisoptric name.

Without an `https://` origin in `CORS_ORIGINS`, links in emails and the passkey step of an agent's sign-in go to `https://console.eisoptric.com`. On `localhost`, use an authenticator app and open the console yourself.

Google Cloud KMS and Resend are required. There is no local key store and no SMTP support.

### Deployment and tests

- With the setup in `infra/gcp`, each repository's deployer holds `roles/run.developer` on the whole project (see [Identities](infra/gcp/README.md#identities)), so either pipeline can change the other's Cloud Run resources. To prevent that, scope the grant to each service and to the migrate job.
- `infra/gcp/rotate-db-password.sh` has only been run against stand-in commands, never against a second Cloud SQL instance.
- On Cloudflare's free plan nothing sits between Cloudflare and Cloud Run, so the `*.run.app` URLs are public and `ORIGIN_AUTH_SECRET` alone keeps clients off them. Until it is rotated, a leaked value lets anyone bypass Cloudflare's rules (see [Ingress](infra/gcp/README.md#ingress-cloudflare-on-the-free-plan)).
- The outside uptime check is a Cloud Monitoring check that `infra/gcp/uptime-checks.sh` creates (see [Uptime checks from Cloud Monitoring](infra/gcp/README.md#uptime-checks-from-cloud-monitoring)). That Cloudflare's Bot Fight Mode lets Google's probes through is inferred from the worker's own checks, not seen.
- Tests run on SQLite by default, which does not check parameter types and takes no row locks. Changes to raw SQL, migrations or locking also need a run against PostgreSQL.

## License

[Apache License 2.0](LICENSE) © 2026 Rick Weng. See [`NOTICE`](NOTICE). Versions released before this change were licensed under FSL-1.1-ALv2.
