<p align="center">
  <img src="media/logo/gatekeeper-lockup-256.png" alt="clagentic:gatekeeper" width="260" />
</p>

<h4 align="center">Agent identity and role-scoped access. Built for builders.</h4>

<p align="center">
  <a href="https://clagentic.ai"><img src="https://img.shields.io/badge/-clagentic.ai-00CFFF?style=flat&logoColor=white" alt="clagentic.ai" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-FSL--1.1--MIT-blue?style=flat" alt="License: FSL-1.1-MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white" alt="Go 1.26+" />
  <a href="https://ko-fi.com/clagentic"><img src="https://img.shields.io/badge/Ko--fi-FF5E5B?style=flat&logo=ko-fi&logoColor=white&label=support" alt="Support on Ko-fi" /></a>
</p>

Who is this agent, and what may it do? Gatekeeper answers both. Part of the [clagentic](https://clagentic.ai) suite.

---

Gatekeeper is built around two things:

1. **Agent identity.** An open contract, the [Identity Assertion](docs/identity-contract.md): a signed, short-lived statement of which actor is acting, on whose behalf, under which role ceiling, and where the request came from. Any tool verifies it with a standard JWS library; any peer in an agent-to-agent (A2A) exchange can validate it. The contract, its [schemas](schemas/), and its signed [conformance vectors](vectors/README.md) are the only things tools share. No tool imports Gatekeeper's code.
2. **Role-scoped access.** Given a role, Gatekeeper mints a **short-lived, role-scoped GitHub App installation token** narrowed to exactly what that role is allowed to do, and nothing more. Identity is what tells Gatekeeper which roles a caller may ask for.

## Modes

Gatekeeper's two halves are independently usable.

| Mode | What you run | What you need | What you get |
|------|--------------|---------------|--------------|
| **Issuer-only** | The identity issuer | A signing key and its published key set. No GitHub App, no secret broker, no roles configuration. | Verifiable agent identity and attribution for every tool that implements the contract. |
| **Mint-only** | `gatekeeper mint` | GitHub Apps, a secret broker, a `roles` configuration, and an attestation source (below). | Role-scoped installation tokens, as before. |
| **Both** | Issuer and mint | Everything above. | The issued identity is the attestation that decides which roles a caller may mint. |

Status in this release: the contract, schemas and conformance vectors are published (the identity half is a specification that any issuer can implement), and mint-only is implemented. The Gatekeeper issuer itself, and minting driven by an identity assertion, are not part of this release. Mint-only uses the attestation layer described in [`docs/SETUP.md`](docs/SETUP.md).

## What an attestation provider adds

Every consumer of the contract works without any attestation provider: it declares its actor itself, and says so on every record it writes. Pointing it at a provider that issues Identity Assertions adds:

- **Unforgeable agent identity.** The actor is signed by an issuer the agent cannot impersonate, instead of being a name the agent reports about itself.
- **A delegation chain.** Who the work is for, which agent did it, and what that agent was spawned under, in one verifiable `act` chain.
- **Origin.** Whether a human, a schedule, a loop, a trigger or another agent started the turn.
- **A role ceiling.** The roles the actor may be granted, signed, so consumers do not each keep their own list of who may do what.
- **Cross-tool agreement.** Every tool that verifies the contract reaches the same answer about who acted, and each record states which provider and grade vouched for it.

Without a provider you keep self-reported names, no chain and no ceiling. That is a valid way to run; it is just labeled as declared.

## Roles

Gatekeeper ships four generic roles for the mint half:

| Role       | Can do                                                        | Cannot do                          |
|------------|---------------------------------------------------------------|------------------------------------|
| `builder`  | Push feature branches, open/update PRs                        | Merge, push to the default branch  |
| `reviewer` | Submit PR reviews (approve / request changes), comment        | Push code, merge                   |
| `merger`   | Merge PRs, push to the default branch                         | Open PRs, author feature work      |
| `security` | Post security review comments, request changes                | Push code, merge                   |

The roles are **generic**. Gatekeeper does not know or care what agents you run. You map your own agents to roles in your own configuration. Gatekeeper's only job is: given a role, return a token scoped to that role's permissions.

You can also define **custom roles** in `config.yaml` without forking code — for example a `releaser` scoped only to tagging, or a `deployer` with deployment write access. See [`docs/ROLES.md`](docs/ROLES.md) under "Adding a custom role" for the config schema.

## Why it exists

GitHub forbids an actor from approving its own pull request. A workflow where one identity builds, reviews, and merges therefore cannot produce a credible, auditable "built → reviewed → merged by separate actors" trail. Gatekeeper solves this by minting distinct, role-narrowed tokens from distinct GitHub Apps, so every PR visibly flows through separate build, review, and merge actors. An optional `security` role can add an independent security review gate on top of that core trail.

The App private keys never touch the agent. Gatekeeper reads them from a pluggable secret broker (OpenBao by default), signs the App JWT server-side, and hands the agent only a ≤1-hour installation token narrowed to its role.

## What this is NOT

- It is **not** a dispatcher, a queue, or an agent framework. It establishes who an agent is and mints role-scoped tokens. That is the whole surface.
- It is **not** coupled to any specific set of agents. Agent→role mapping lives in the consumer, not here.
- It does **not** store long-lived secrets. The broker does.

## Composes with

Gatekeeper serves **any** consumer that can call its mint path — nothing here
imports or assumes a particular caller. [clagentic: loadout](https://github.com/clagentic/clagentic-loadout)
is the reference **consumer**: its `TokenProvider` seam treats Gatekeeper as
one interchangeable minting provider among several (a static token, a
bring-your-own minting command, or no provider at all each work equally well
there). Neither project imports the other.

Concretely, the seam works like this: Gatekeeper mints a scoped, short-lived
GitHub App installation token for a role (see "Usage" below); a consumer
calls `gatekeeper mint --role <role>` and uses the returned token for the
git/API operations that role permits. `--json` mode additionally returns the
broker-verified App slug alongside the token (see "Structured output" below
and [`docs/ROLES.md`](docs/ROLES.md#returned-identity-the-verified-app-slug-travels-with-the-token))
so a consumer that needs to know which App/bot identity a role maps to can
adopt that value instead of separately declaring it.

This is optional in both directions. A Gatekeeper user who never touches
loadout loses nothing — Gatekeeper's entire contract is the CLI/JSON output
documented in this README, usable by any caller that can shell out or read
JSON. A loadout user who never touches Gatekeeper loses nothing either — the
Forgejo path works fully standalone with a static token, and GitHub's
App-token path accepts any `TokenProvider` implementation, not only
Gatekeeper's.

## Attestation substrate for agent-to-agent (A2A) callers

Gatekeeper's attestation layer (`internal/attestation`) resolves *who is
asking* before anything is minted (see [`docs/SETUP.md`](docs/SETUP.md)).
Two additions extend that substrate for a remote-facing, agent-to-agent
caller — a caller whose minted credential crosses a trust boundary to a
peer, rather than being used purely locally:

- **Structured sidecar records** (`attestation.sidecars[].identity_field`):
  a sidecar entry can opt into parsing its file as a structured (JSON or
  YAML) record and reading a named field as the attested identity, instead
  of treating the whole file as the identity string. The rest of the
  record — a parent-session id, a spawn id, a generic caller-type
  classification, a spawn timestamp — is captured for cross-attribution
  and audit whenever present. A structured record that is present but
  malformed (unparseable, or missing/empty/non-string in the named field)
  is a hard, fail-closed error naming the field — never treated as "no
  identity."
- **Domain-aware fail-closed MISS**: for a remote-facing (A2A) mint
  request, a per-spawn attestation miss now refuses outright rather than
  falling through to a session-scoped identity — closing a
  confused-deputy path where a spawn with no attestation of its own would
  otherwise mint a peer-facing credential under its parent's (higher-trust)
  identity. Local GitHub/reader mints are unaffected: a per-spawn miss
  still falls through to the session sidecar exactly as before, since a
  long-lived lead session legitimately has no per-spawn sidecar of its
  own.

**What this repository ships today:** the full A2A mint path —
`gatekeeper mint-a2a`. The attestation substrate (structured-record parsing,
the attribution fields it carries, and the domain-aware resolution policy,
`internal/attestation.DomainResolver`) feeds a config-driven entitlement gate
(`internal/a2apolicy`, `a2a_mapping`) which, once permitted, brokers issuance
of a peer-facing OIDC token through OpenBao (`internal/a2atoken` /
`internal/a2amint`, `a2a_provider`): gatekeeper signs a short-lived
assertion with its own key and exchanges it at OpenBao's JWT auth mount —
OpenBao alone signs the returned token. See
[`docs/SETUP.md`](docs/SETUP.md#a2a-token-flow-from-attested-spawn-to-a-peer-validated-wire-jwt)
for the full attested-spawn -> PDP -> OpenBao-issuance -> wire-JWT ->
peer-validation walkthrough,
[`docs/SETUP.md`](docs/SETUP.md#the-a2a-caller-attestation-contract-required-fields)
for the published required-fields contract a sidecar producer implements,
and [`docs/SIDECAR-READ-CONTRACT.md`](docs/SIDECAR-READ-CONTRACT.md) for
the generalized, tool-agnostic read-contract sections this substrate
follows. This command is additive and off by default: a deployment that
never sets `a2a_provider` in `config.yaml` sees byte-identical behavior on
the existing GitHub-domain `gatekeeper mint` path.

## Usage

```bash
# Mint a token for the builder role, scoped to one repo.
gatekeeper mint --role builder --repo owner/name

# Returns a short-lived installation token on stdout.
```

A consumer (e.g. an agent dispatcher) calls `gatekeeper mint --role <role>` with the role mapped to its agent, then uses the returned token for the git/API operations that role permits.

### Editing the config

```bash
# Show what would change; writes nothing.
gatekeeper config set --config config.yaml --check roles.builder.min_grade=workload

# Apply it: backs up the file, writes atomically, reads it back.
gatekeeper config set --config config.yaml roles.builder.min_grade=workload

# Read keys back; --json for one object.
gatekeeper config get --config config.yaml [--json] [KEY...]
```

Settable keys: `attestation.configured.{type,source,agent_id_source,session_id_source}`,
`roles.<role>.entitled_identities` and `roles.<role>.min_grade`. See
[`docs/SETUP.md`](docs/SETUP.md#editing-the-mint-config-gatekeeper-config).

### A2A (agent-to-agent) tokens

```bash
# Mint a peer-facing OIDC token for an attested A2A caller, scoped to one
# peer audience. Requires attestation.sidecars, a2a_mapping, and
# a2a_provider all configured — see docs/SETUP.md's "A2A token flow"
# section for the full walkthrough.
gatekeeper mint-a2a --audience peer-project-x

# Returns a short-lived, OpenBao-issued OIDC token on stdout, whose "sub"
# claim resolves natively to the caller's real OpenBao entity.
```

This is a separate, additive command from `gatekeeper mint` above — see
[`docs/SETUP.md`](docs/SETUP.md#a2a-token-flow-from-attested-spawn-to-a-peer-validated-wire-jwt)
for setup and the full attested-spawn -> issuance -> peer-validation flow.

### Structured output: inheriting the verified App slug

When a role has the App-slug verification gate configured (`app_slug` +
`app_slug_path`, see [`docs/ROLES.md`](docs/ROLES.md#adding-a-custom-role)),
Gatekeeper already reads the App's *actual* slug from the broker and checks
it against the configured expectation before minting. `--json` surfaces
that verified value instead of discarding it:

```bash
gatekeeper mint --role builder --json
# {"token":"ghs_...","expires_at":"2026-01-01T00:00:00Z","app_slug":"your-builder-app-slug"}
```

`app_slug` is the broker-**verified** identity, not a copy of the configured
expectation — a consumer that needs to know which App/bot identity a role
maps to (for example, to attribute a commit or a review to the right bot
login) can inherit this value instead of separately declaring it in its own
configuration. Optional, additive, backward compatible: the default
`gatekeeper mint` invocation (no `--json`) is unchanged, and a role with no
App-slug binding configured simply omits `app_slug` from the JSON object.
Gatekeeper does not require any particular consumer to exist — this is a
plain, documented CLI output shape any tool can read, or ignore.

## Configuration

Copy `config.example.yaml` to `config.yaml` and fill in your values. All deployment-specific values — org name, broker endpoint, broker secret paths, role→app bindings — live there. No hardcoded org names, hostnames, paths, or identities exist in the code.

`mint`, `mint-a2a` and `serve` find the file when `--config` is absent: `CLAGENTIC_GATEKEEPER_CONFIG`, else `./config.yaml` (deprecated; one stderr line says so), else `~/.config/clagentic/gatekeeper/config.yaml`, else `/etc/clagentic/gatekeeper/config.yaml`. An explicit `--config` always wins. See [`docs/SETUP.md`](docs/SETUP.md#config-file-location) for the details and the migration note.

```yaml
github:
  owner: your-org-name
  api_base: https://api.github.com

broker:
  type: openbao        # openbao | vault | env | file
  endpoint: https://broker.example.com
  auth: approle        # approle | token

roles:
  builder:
    app_id_path: secret/gatekeeper/builder/app-id
    installation_id_path: secret/gatekeeper/builder/installation-id
    private_key_path: secret/gatekeeper/builder/private-key
  # ... reviewer, merger
```

See [`config.example.yaml`](config.example.yaml) for the full reference.

## One-time setup (per installer, manual)

Registering a GitHub App requires a one-time manual step — Gatekeeper cannot script first-time App creation.

1. Register four GitHub Apps on your org: one each for `builder`, `reviewer`, `merger`, and `security`, with the per-role permissions in [`docs/ROLES.md`](docs/ROLES.md).
2. Install each App on the target repos.
3. Store each App's `app-id`, `installation-id`, and `private-key` in your broker at the paths your `config.yaml` points to.
4. Apply a branch ruleset (see [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md)) that requires PR + review and restricts who may push the default branch.

After that, everything is code.

## Secret broker

Gatekeeper's broker is pluggable:

| Type      | Use case           | Credentials from                                                    |
|-----------|--------------------|---------------------------------------------------------------------|
| `openbao` | Production         | `BROKER_ROLE_ID` + `BROKER_SECRET_ID` (AppRole) or `BROKER_TOKEN`  |
| `vault`   | Production (Vault) | Same env vars                                                       |
| `env`     | Local dev / CI     | Env var name is the secret path                                     |
| `file`    | Local dev / CI     | File path is the secret path                                        |

The private key is read server-side only, used to sign the App JWT, and never returned, logged, or persisted.

## Docs

- [`docs/identity-contract.md`](docs/identity-contract.md) — the Identity Assertion contract: claims, key discovery, local delivery, A2A peer validation, versioning
- [`docs/RUNTIME-HOOKS.md`](docs/RUNTIME-HOOKS.md) — how an assertion is bound to its runtime process, and the Claude Code and process adapters that deliver it
- [`docs/LIVE-TEST.md`](docs/LIVE-TEST.md) — `make live-test`: the real caller shapes run against an isolated issuer, for a merge gate or a developer
- [`schemas/`](schemas/) — JSON Schemas for the assertion claims and issuer trust / key discovery
- [`vectors/`](vectors/README.md) — signed conformance vectors for verifiers and peer validators
- [`docs/SETUP.md`](docs/SETUP.md) — attested identity, the fail-closed trust model, and configuring your own attestation source
- [`docs/ROLES.md`](docs/ROLES.md) — per-role GitHub App permission tables
- [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md) — branch ruleset and CODEOWNERS reference
- [`docs/DESIGN.md`](docs/DESIGN.md) — module architecture and security invariants

## Build

```bash
go build ./cmd/gatekeeper
```

## Running tests

```bash
# Every package.
clagentic-loadout test run full

# Only the packages containing the given files (.go and _test.go paths; other
# paths select nothing). Each package runs once.
clagentic-loadout test run files internal/deadline/deadline.go cmd/gatekeeper/main.go

# Race detector over the whole module.
clagentic-loadout test run tier race
```

The `files` form maps each path to its package through
`internal/tools/gotestfiles`, a repo-internal tool that is not part of the
shipped binary.

Requires Go 1.26 or newer. `go.mod` also names a toolchain; a Go from 1.21 on
fetches it itself unless `GOTOOLCHAIN=local`. External dependencies are
`gopkg.in/yaml.v3` (config) and `golang.org/x/sys` (handle-relative no-follow
opens on every unix platform).

## Install

```bash
make install
```

Builds the `gatekeeper` binary and installs it to `/usr/local/bin` by default. Override the destination with `PREFIX` and/or `DESTDIR` — no paths are hardcoded to any specific environment:

```bash
# Install under your home directory instead of /usr/local
PREFIX=$HOME/.local make install

# Stage into a packaging root without touching the live prefix
make install DESTDIR=/tmp/staging PREFIX=/usr
```

## Support

If clagentic:gatekeeper is useful to you: [ko-fi.com/clagentic](https://ko-fi.com/clagentic)

## Disclaimer

Not affiliated with Anthropic or OpenAI. Claude is a trademark of Anthropic. Codex is a
trademark of OpenAI. Provided "as is" without warranty. Users are responsible for
complying with their AI provider's terms of service.

## License

[FSL-1.1-MIT](LICENSE) — Functional Source License 1.1, with MIT as the Change License.

Free for personal, internal-business, evaluation, research, and non-commercial use.
Not free for offering this tool (or a substantial fork) as a competing commercial product.
Each release auto-converts to MIT on its second anniversary.
