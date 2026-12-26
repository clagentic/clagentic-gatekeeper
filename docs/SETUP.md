# Setup — attested identity and the trust model

This doc is for a consumer setting up Gatekeeper for the first time. It covers
one specific piece of the setup: how Gatekeeper decides *who is asking* before
it decides *what they're allowed to mint*. A caller no provider identifies is
refused; nothing answers in its place.

Authoritative source for everything below: [`internal/attestation/attestation.go`](../internal/attestation/attestation.go)
(package doc + `Resolver.Resolve`), [`internal/attestation/chain.go`](../internal/attestation/chain.go)
(`NewChain`), and [`internal/config/config.go`](../internal/config/config.go)
(`AttestationConfig`). If this doc and the code ever disagree, the code wins —
file an issue.

## The three-layer trust model (tome #700)

Gatekeeper's authorization decision is three layers, and this doc is about
layer 1 only:

1. **Attested invoking identity** — who is actually asking, per whatever your
   deployment's identity source vouches for. This is `internal/attestation`,
   covered below. It is *resolved*, never self-declared by the caller.
2. **Caller role / `--caller`** — which role the attested identity is entitled
   to mint (`roles.<name>.entitled_identities` in `config.yaml`; see
   [`docs/ROLES.md`](ROLES.md) for the full entitlement + App-slug
   verification gate).
3. **Credential grantor** — the secret broker that actually holds the GitHub
   App credentials for the role once entitlement is verified.

Layer 1 only answers "who is this." It carries no policy of its own — mint
decides what an identity may do (layer 1 -> 2), and the broker decides what
credentials that role gets (layer 2 -> 3).

## Attested identity: how it's resolved

`internal/attestation.Resolver` tries a **fixed order** of providers and
returns the first identity found:

0. **Identity assertion** — when `attestation.assertion` is configured, the
   signed assertion delivered through `CLAGENTIC_IDENTITY_DIR` is verified
   and used first. See "Identity Assertion provider" below.
1. **Configured provider** — your own identity source, pointed at via
   `config.yaml`. See below.

A caller neither layer identifies is refused (`ErrNoIdentity`) before any broker
read. There is no third layer: the OS user and identity files a harness leaves
behind are never consulted. A deployment that still relied on them follows
"Migrating off the sidecar and OS-user providers" below.

The order is fixed by `NewChain` and is not configurable. What *is*
configurable is whether layers 0 and 1 exist at all — an unconfigured layer is
omitted from the chain, not stubbed in.

## Identity Assertion provider

The assertion provider lets `gatekeeper mint` take the caller's identity, roles
and grade from the signed Identity Assertion defined in
[`identity-contract.md`](identity-contract.md), instead of a name that an
environment variable merely states.

```yaml
attestation:
  assertion: {}            # trust the local `gatekeeper serve` issuer only
  # assertion:
  #   issuers:             # and these, in addition
  #     - iss: https://issuer.example
  #       jwks: /etc/gatekeeper/issuer-example-jwks.json   # optional
roles:
  merger:
    min_grade: workload    # optional; "workload" or "harness" (default)
```

How a mint resolves with it configured:

1. `CLAGENTIC_IDENTITY_DIR` unset or empty: the provider declines
   (`ErrNoIdentity`) and the configured provider answers exactly as without
   it. When it has no identity either, the mint is refused.
2. Set: the directory and `identity.jwt` are checked as the contract's
   section 6 requires (absolute path, owned by the caller with mode 0700, the
   file opened without following a symlink and a regular file, at most 16384
   bytes), then the assertion is verified in the contract's section 4 order:
   `EdDSA` or `ES256`, `iss` matched exactly against the trusted issuers, the
   key found by `kid` in that issuer's key set, `cia` equal to 1, `exp`, `nbf`
   and `iat` with zero leeway, the claim shape, no `aud`, and `dir` equal to the
   directory it was read from.
3. **Any failure here is a hard error.** The mint is refused and no later
   provider is consulted, so a forged, expired or misdirected assertion is never
   replaced by a weaker identity. An unreachable key set is also a refusal.

The trusted issuers are the local serve issuer, which is always trusted (its
`iss` is `identity.issuer`, else `unix://<socket path>`, and its key set is
`identity.jwks_path` when set, else fetched from the socket), plus each entry in
`attestation.assertion.issuers`. Trust is exactly that list; nothing a token
names is trusted. A key set locator is an absolute path or `file:` URL, an
`http(s)` URL (plain `http` only for a loopback host) or a `unix:` socket URL;
left out it is derived from `iss` by the contract's section 5.1. Network reads
time out, are capped at 65536 bytes and do not follow a redirect to another
host; a key set file must be a regular file that group and other cannot write.

What mint then decides, for an identity that came from an assertion:

- **Entitlement is the assertion's roles.** The requested role must be in them;
  otherwise the mint is refused naming the requested role and the roles the
  assertion carries. The roles are a ceiling the issuer set, so being in them is
  what entitles, not `entitled_identities`.
- **`roles.<name>.min_grade`** refuses an assertion of a lower grade, naming both
  grades. `workload` ranks above `harness`; the default is `harness`, which every
  valid assertion meets.
- **`entitled_identities` only narrows.** When it is set for the role, the
  assertion's subject (`act.sub`, else `sub`) must also be listed.
- Every decision for an assertion identity writes one audit line to stderr naming
  the subject, grade, issuer and role: `mint audit: subject=... grade=...`.
  `gatekeeper mint --json` also returns `identity` (`subject`, `source`, `grade`,
  and `agent_id` and `session_id` when present) next to `token` and `app_slug`.
  Neither the audit line nor `identity` appears unless `attestation.assertion`
  or `attestation.configured` is configured.

An identity from the configured provider (see "Configuring your own attestation
source") has grade `harness`, is entitled by `entitled_identities`, and is
subject to `min_grade`: a role with `min_grade: workload` refuses it, naming the
required and actual grade, before any broker read. It is audited and returned
by `--json` like an assertion identity.

Every mint resolves the same way, whether the caller is a lead session or a
spawned subagent: the assertion when one is delivered, then the configured
provider. No variable the caller's environment carries selects another source.

### Standalone and integrated

- **Standalone:** one host runs `gatekeeper serve` and `gatekeeper mint` from
  the same `config.yaml`. `assertion: {}` is enough: mint verifies against the
  key set the local serve publishes.
- **Integrated:** assertions come from an issuer that is not this host's serve
  (another service, another host). List its `iss` and, when it cannot be derived,
  its key set locator under `attestation.assertion.issuers`. Gatekeeper never
  needs to import that issuer's code: the contract and the vectors are the whole
  interface.

### Conformance

The provider is tested against the vendored conformance vectors in
[`vectors/v1`](../vectors/README.md), contract version 1.0.0 (`cia` 1): every
vector's expected outcome must match (`TestVendoredVectorsMatchProvider`). A
vector set of a different contract version fails that test until the provider is
updated to it. The verifier is written from the contract with the Go standard
library; it adds no dependency.

### Platforms

Delivery checks need file ownership and no-follow opens, so the provider works
on linux and darwin. On windows an assertion cannot be proven safe: with
`CLAGENTIC_IDENTITY_DIR` set the mint is refused, and with it unset the provider
declines as above.

## Binding is fail-closed

If a provider has nothing to offer for the current invocation, it declines
(`ErrNoIdentity`) and `Resolver.Resolve` falls through to the next provider in
the chain. That is the *only* case that falls through.

Any other error — a configured provider that is set up but broken (for
example, `configured.type: file` pointing at a file that exists but can't be
read for a permissions reason other than "not found") — is returned
immediately as a hard failure. Resolution stops. It does **not** silently
fall through to a later layer.

In practice this means: a misconfigured attestation source fails closed. You
will see an error, not a silent downgrade to a weaker identity source.

## Configuring your own attestation source (layer 1)

This is the `attestation.configured` block in your `config.yaml` (see
[`config.example.yaml`](../config.example.yaml) for the full annotated
reference):

```yaml
attestation:
  configured:
    type: ""      # "env" | "file" — empty disables this layer
    source: ""    # env var name (type: env) or file path (type: file)
    agent_id_source: ""    # optional, type env only: env var holding the instance id
    session_id_source: ""  # optional, type env only: env var holding the session id
```

- `type: env` — Gatekeeper reads the attested identity from the environment
  variable named by `source`. Suitable when your harness already exports the
  invoking identity into the process environment. `agent_id_source` and
  `session_id_source` may name two more variables; their values are carried as
  `agent_id` and `session_id` on the audit line, in `--json` `identity` and in
  the mint record's `caller`. An unset or empty one (a main thread has no
  instance id) is omitted, not recorded as an empty string. Setting either with
  `type: file` or with no type is a load error naming the key.
- **Grade and no fallthrough.** An identity from this layer has grade `harness`
  and is checked against the role's `entitled_identities` and `min_grade`.
  Once the subject variable (or file) answers, an identity that is not
  entitled is refused, not replaced. With the subject empty or unset the layer
  declines, and with no assertion delivered either the mint is refused.
- `type: file` — Gatekeeper reads the attested identity from the file at
  `source` (trimmed of whitespace). Suitable when your harness writes the
  invoking identity to a known file outside the process environment.
- `type: ""` (empty/omitted) — this layer is disabled entirely; only an
  assertion can identify a caller.

**Config location:** this is Gatekeeper's own `config.yaml` (copied from
`config.example.yaml` per the main [README](../README.md#configuration)).
Gatekeeper itself does not read a `.clagentic/loadout/` path — that path is
the *per-repo* loadout config consumed by `clagentic-loadout` (operator-
ratified, tome #701), and is a separate setting in that consumer repo's own
`.clagentic/loadout/config.yaml`, documented there. If you are also running
`clagentic-loadout`, do not confuse its per-repo loadout config with
Gatekeeper's own `config.yaml` described here — this doc covers only what
Gatekeeper itself consumes.

## Config file location

`gatekeeper mint`, `mint-a2a` and `serve` take `--config <path>`. When it is
absent they use the first of these that applies:

| Order | Source | Notes |
|---|---|---|
| 1 | `--config <path>` | Always wins. Prints no deprecation line. |
| 2 | `CLAGENTIC_GATEKEEPER_CONFIG` | When set and non-empty. A set variable naming a missing file is an error that names the variable. |
| 3 | `./config.yaml` | Deprecated. Used as before when it exists in the working directory, with one stderr line that names the standard files and, if one exists, the one that would have been used. |
| 4 | `~/.config/clagentic/gatekeeper/config.yaml` | The user config directory (`$XDG_CONFIG_HOME` when set). |
| 5 | `/etc/clagentic/gatekeeper/config.yaml` | System-wide. |

When none exists the command exits non-zero and names every path it tried.

`./config.yaml` ranks above the standard files so a caller that works today
keeps reading the same file. The deprecation line shows which callers still rely
on it. A later release will remove it.

Commands whose `--config` is optional or required with no default keep that
behaviour: `config set`, `config get`, `mint-record summary`, `self-check`,
`serve-restart`, `serve-install`, `issue-session`, `issue-child` and
`hook process` do not use this chain. `serve-restart`'s spawn-root report applies
the chain to a running `serve` that was started with no `--config`, using that
process's own environment and working directory.

### Migration

Gatekeeper does not read a bare `GATEKEEPER_CONFIG` variable. A caller that
reads it should switch to `CLAGENTIC_GATEKEEPER_CONFIG`. A caller that relies on
`./config.yaml` keeps working and prints the deprecation line; move the file to
the user or system path, or pass `--config`, to silence it.

## Migrating off the sidecar and OS-user providers

Earlier releases had two more providers behind the configured one: a sidecar
adapter that read an identity file a harness wrote (`attestation.sidecar` and
`attestation.sidecars`) and an OS-user fallback behind
`attestation.allow_os_user`. Both are removed, with the per-spawn mint domains
that were built on the sidecar. The mint chain is the assertion (when
configured), then `attestation.configured`, and a caller neither identifies is
refused.

A config that still carries `attestation.sidecar`, `attestation.sidecars` or
`attestation.allow_os_user` is refused at load by every command that reads it
(`mint`, `mint-a2a`, `serve`, `config set`, `config get`), naming each key, the
`config migrate` command and this section. The value of the key does not matter:
`allow_os_user: false` is refused too.

**Upgrading: migrate every existing config before you install the new build.**
The earlier build reads a config without these keys. Only a caller that an
assertion or the configured source already identifies keeps working after the
migration, between the two steps and after a rollback. A caller known only
through a sidecar or the OS user is refused from the moment the config is
migrated.

Check for such callers first. Where the config sets `mint_record_path`,
`gatekeeper mint-record summary --config <path>` shows whether any caller still
resolves through one of those sources: they are listed as `sidecar` and
`builtin` (the OS user). Without a mint record, check each caller's environment
for an assertion or the configured source.

Run the command from the new source tree, since the installed build does not have
it yet:

```
go run ./cmd/gatekeeper config migrate --config <path> [--check]
```

`serve-install` migrates only the config the serve unit names. A separate config
that `mint` reads needs its own run.

To migrate:

1. Give every caller an identity the chain still reads: an assertion
   (`attestation.assertion`, delivered through `CLAGENTIC_IDENTITY_DIR`) or an
   `attestation.configured` source that the caller's environment sets (see
   "Configuring your own attestation source"). List the identity it yields in
   the role's `entitled_identities` when the source is `configured`; an
   assertion is entitled by its own roles.
2. Remove `attestation.sidecar`, `attestation.sidecars` and
   `attestation.allow_os_user` from the config with `gatekeeper config migrate
   --config <path>`. Its migration `remove-legacy-attestation-keys` removes those
   three keys, prints each key it removed and the backup's path, leaves every
   other key, value and comment as it is, and a second run writes nothing (see
   "Migrating a config"). `gatekeeper serve-install` applies the same migration
   to the serve unit's config, before `serve-restart`.
3. A spawned subagent that has no assertion and no configured source is refused
   naming the missing identity. It is never resolved as its parent: no variable
   in its environment and no file at a path a sidecar used to read is consulted.

`mint-a2a` accepts an Identity Assertion only, since its token crosses a trust
boundary to a peer. Without a delivered assertion it refuses with `attestation:
an identity assertion is required and none was delivered`, whether the assertion
provider is configured or not, and an identity from `attestation.configured` is
not accepted there. The A2A role that `a2a_mapping` maps the caller to must also
be in the assertion's `roles` list. See "A2A token flow" below.

The contract for what an A2A *peer* validates is the Identity Assertion
contract, [`docs/identity-contract.md`](identity-contract.md) (section 9).

## A2A caller entitlement mapping (`a2a_mapping`) — lr-0ae541

Once an A2A caller's identity is attested (the sections above), a separate
policy decision governs what that identity may actually *do*: which A2A
caller role it holds, and which peer audience(s)/scope(s) that role may
request a mint for. This is `internal/a2apolicy` — config-driven, and a
distinct mapping from `roles.<name>.entitled_identities`
([`docs/ROLES.md`](ROLES.md)), which governs the existing GitHub-domain
mint (`internal/mint`, role -> App-slug). `a2a_mapping` maps identity ->
A2A role -> permitted peer audiences instead of identity -> GitHub role.

This mapping runs strictly **after** attestation and **before** issuance:
it consumes the already-attested identity string plus a requested audience,
and either returns the role to pass to issuance or refuses. It does not
itself mint or issue any credential — the token-provider that consumes an
approved role/audience is a separate, downstream piece of work (lr-890fae).

### Config shape

```yaml
a2a_mapping:
  peer-agent-alpha:      # attested identity (Identity.Subject value)
    role: peer-builder   # A2A caller role name, generic vocabulary
    audiences:           # peer audience(s)/scope(s) this role may mint for
      - peer-project-x
      - peer-project-y
```

See `config.example.yaml` for the full annotated (and, by default,
commented-out) reference stanza.

### Fail-closed semantics

- **No `a2a_mapping` stanza configured at all**: `internal/a2apolicy.Policy`
  is fully closed — every identity/audience request is refused. This has
  **zero effect** on the existing GitHub-domain mint gate
  (`roles.<name>.entitled_identities`) — the two mappings are independent,
  and an absent `a2a_mapping` stanza cannot widen or narrow anything
  `internal/mint` already governs. Existing deployments upgrading to a
  gatekeeper version with this mapping see byte-identical GitHub-domain
  mint behavior.
- **Attested identity absent from the mapping**: refused with a structured
  `*a2apolicy.DeniedError` naming the *resolved* identity and the requested
  audience — never a stale or guessed value. The error's `Role` field is
  empty in this case, since no role was ever resolved for an unmapped
  identity.
- **Identity present, but its role does not cover the requested audience**:
  refused with a `*a2apolicy.DeniedError` naming the resolved role and the
  denied audience.
- **Identity present, requested audience covered**: the mapped role is
  returned for issuance to consume.

The mapping alone does not grant the role. `gatekeeper mint-a2a` also requires
the mapped A2A role to be in the delivered assertion's `roles` list, which is the
caller's role ceiling ([`identity-contract.md`](identity-contract.md), section
7). A role that is not listed, or an empty list, is refused naming the subject
and the role, before any broker read or issuance call.

### Roster-agnostic by design

Both the identity keys and the `role`/`audiences` values in `a2a_mapping`
are ordinary deployment-supplied strings — gatekeeper source contains no
agent names, org names, or other deployment-specific identities anywhere in
`internal/a2apolicy` or this mapping's config schema. The example above
(`peer-agent-alpha`, `peer-builder`, `peer-project-x`) uses invented names
precisely so a released clone of this repository never ships anyone's real
crew roster.

## A2A token flow: from attested spawn to a peer-validated wire JWT

Once an A2A caller's identity is attested (layer 1, above) and its role/
audience entitlement is checked (`a2a_mapping`, above), `gatekeeper mint-a2a`
brokers issuance of the actual peer-facing credential. This section is the
end-to-end walkthrough: assertion attestation -> gatekeeper's policy decision
(PDP) -> OpenBao issuance -> the wire JWT -> peer validation.

### The mechanism (B3 — attest-and-route, not mint-on-behalf-of)

An earlier design considered having gatekeeper mint directly through its own
OpenBao credential on behalf of an arbitrary attested caller. That does not
work: OpenBao rejects a template-supplied `sub` override on an
`identity/oidc/role` (a reserved key) and always stamps the *authenticated*
entity's own id. The mechanism gatekeeper actually implements is different,
and is *stronger*, not a workaround:

1. **Assertion attestation** (layer 0 above) resolves the caller's identity
   from the Identity Assertion delivered through `CLAGENTIC_IDENTITY_DIR`
   (`act.sub`, else `sub`). For `mint-a2a` specifically, this is the only
   source: with no assertion delivered the command refuses with
   `attestation.ErrAssertionRequired` (an identity assertion is required and
   none was delivered) and never falls back to the configured provider.
2. **Gatekeeper PDP**: `internal/a2apolicy.Policy.Check(identity, audience)`
   resolves the attested identity's A2A caller role and verifies that role
   covers the requested audience (`a2a_mapping` in `config.yaml`, documented
   above). An identity absent from the mapping, or a role that does not
   cover the requested audience, refuses here — **before any OpenBao call
   at all**. So does a mapped role that is not in the assertion's `roles`
   list.
3. **Gatekeeper signs a short-lived JWT ASSERTION** with its **own** key
   (`a2a_provider.assertion_private_key_path`, read from the broker like any
   other secret): `sub` = the already-attested, already-entitled caller
   identity from step 1. This assertion is gatekeeper's, and gatekeeper's
   alone — it is never OpenBao's issuing key, is rotatable independently,
   and is never persisted or logged.
4. **OpenBao issuance (the actual token exchange)**: gatekeeper POSTs the
   assertion to OpenBao's dedicated JWT auth mount
   (`/v1/auth/<a2a_provider.auth_mount>/login`). OpenBao independently
   verifies the assertion's signature against its own configured
   `jwt_validation_pubkeys`, narrows via `bound_subject`, and resolves `sub`
   to a **pre-registered entity-alias** on that mount's own accessor — a
   value gatekeeper cannot dictate or fabricate. Gatekeeper then reads
   `identity/oidc/token/<role>` with the resulting client token. **OpenBao
   signs the returned token; gatekeeper never does** — no signing-key
   handling, no in-process signing, anywhere in this path for the
   peer-facing credential.
5. **The wire JWT**: a standard OIDC token, signed by OpenBao, whose `sub`
   claim resolves natively to the caller's real, pre-registered OpenBao
   entity. See "What's on the wire" below for the exact claim set.
6. **Peer validation**: any standard OIDC validator can verify the token
   against OpenBao's discovery/JWKS endpoint — see
   [`docs/identity-contract.md`](identity-contract.md) (section 9) for the
   peer-side validation contract.

This is why the mechanism is called *attest-and-route*, not
*mint-on-behalf-of*: gatekeeper never authenticates to OpenBao pretending to
be the caller, and never asks OpenBao to trust a caller-supplied `sub`.
OpenBao independently re-derives the identity from a signature it verifies
itself, against a binding (the pre-registered entity-alias) it controls.

### What's on the wire (and what isn't)

**The peer-facing token carries a native `sub` claim (the caller's OpenBao
entity id) and a TTL bound — nothing else.** Earlier design iterations
expected additional custom claims (a caller-role claim, a target-audience
claim, a parent-session-attribution claim). Those claims were dropped from
the live-provisioned `identity/oidc/role` template — not by design choice,
but because of an unresolved upstream Vault/OpenBao parser bug (a `{{ }}`
placeholder adjacent to a JSON closing brace is misread as unbalanced
templating syntax; the `hashicorp/vault#30146` family), reproduced against
this exact deployment and tracked separately (openbao `lr-1e7c97`, not
gating). When that bug clears, the claim set widens additively — no
consumer of the token shape described here breaks.

**Do not build a side channel to carry the dropped claims.** This is a
deliberate, reasoned choice, not a gap to route around: this repository is
public and built for multiple independent consumers, and the wire format
staying a **vanilla OIDC token any standard validator handles** is what
keeps it adoptable. A bespoke out-of-band provenance envelope would make the
credential unconsumable by anyone outside a crew running gatekeeper's own
bespoke tooling.

**The authorization decision did not move** — only its restatement on the
wire did. `internal/a2apolicy` still resolves attestation and checks
entitlement before any issuance call, fail-closed, exactly as described
above. What changed is that gatekeeper's own audit record —not the wire
token — is now the place that attribution (caller identity, resolved role,
requested audience) lives. `gatekeeper mint-a2a` writes
one audit line per mint decision (permitted or refused) to stderr, so it is
capturable by any log-collecting harness without contaminating the token
output on stdout. OpenBao's own audit device remains the mint-of-record for
the issuance event itself — gatekeeper's audit record is a separate,
additional record of the PDP decision, not a restatement of what OpenBao
already logs.

### Configuring `a2a_provider`

See the fully annotated `a2a_provider:` stanza in
[`config.example.yaml`](../config.example.yaml). In brief:

```yaml
a2a_provider:
  endpoint: https://bao.example.com
  assertion_private_key_path: secret/gatekeeper/a2a/assertion-private-key
  issuer: your-gatekeeper-issuer-id
  auth_mount: a2a-jwt
  roles:
    peer-builder:
      auth_role: a2a-role
      oidc_role: a2a-oidc-role
```

- **Omitted, or any of `endpoint` / `assertion_private_key_path` /
  `auth_mount` empty**: `gatekeeper mint-a2a` refuses with a clear config
  error at startup. This has **zero effect** on `gatekeeper mint` (the
  GitHub-domain command) — additive, off by default, byte-identical
  existing behavior for a deployment that never sets this stanza.
- **`roles`** maps each A2A caller role named in `a2a_mapping`'s `role:`
  values to the specific OpenBao role names its issuance flows through. A
  role resolved by `a2a_mapping` with no matching entry here refuses closed
  rather than silently falling back to some other role's mapping.

### Running it

```bash
gatekeeper mint-a2a --audience peer-project-x [--config path] [--json]
```

Requires a delivered Identity Assertion (see "The mechanism" above), a
covering `a2a_mapping` entry for the resolved identity/audience pair, and the
mapped A2A role in the assertion's `roles` list.
`--json` emits `{"token", "expires_at", "subject"}`; the default output is
the bare token string, matching `gatekeeper mint`'s own contract.

## Identity Assertion issuer (`gatekeeper serve`)

`gatekeeper serve` is a long-running service that issues the Identity
Assertion defined in [`identity-contract.md`](identity-contract.md). It
listens on a unix socket, reads each peer's uid and pid from the kernel
(`SO_PEERCRED`) and its executable and command line from `/proc`, and signs
what it finds. Nothing a client sends can change who the kernel says it is.

### Commands

| Command | Purpose |
|---------|---------|
| `gatekeeper serve [--socket <path>] [--config <path>]` | Run the issuer. Socket: `--socket`, else `identity.socket_path`, else `/run/clagentic-gatekeeper/identity.sock`. |
| `gatekeeper issue-session [--socket <path>] [--config <path>] [--definition <name>] [--origin <origin>] [--runtime] [--runtime-id <id>] [--runtime-version <v>] [--json]` | Ask for a session assertion. Prints the token, or the full response with `--json`. |
| `gatekeeper issue-child [--socket <path>] [--config <path>] [--parent-token-file <path>] --agent-type <name> --agent-id <id> [--json]` | Ask for a child assertion. The parent token defaults to `$CLAGENTIC_IDENTITY_DIR/identity.jwt`. |
| `gatekeeper self-check [--socket <path>] [--config <path>] [--jwks-path <path>]` | Check that a running `serve` is reachable and that the key set file is byte-identical to the key set the socket serves. |

Every command that names the issuer socket resolves it in one order: the
`--socket` flag, then `identity.socket_path` from `--config`, then
`/run/clagentic-gatekeeper/identity.sock`. The launcher command `hook process`
has no built-in default: it needs `--socket` or a `--config` that sets
`identity.socket_path`. A socket path from any of these
must be absolute and at most 107 bytes (the unix socket path limit); a relative
or longer one is refused, naming the flag or the key. The same absolute-path
rule applies to every other path the config names: `identity.key_path`,
`jwks_path`, `definitions_dir` and `spawn_root`, and
`attestation.configured.source` when its `type` is `file`.

The socket also answers `GET /.well-known/jwks.json` (HTTP/1.1), so a
verifier trusting `iss = unix:///path/to/socket` finds the keys with no extra
configuration.

#### `version`

`gatekeeper version` prints the source the binary was built from:
`clagentic-gatekeeper <commit> dirty=<true|false|unknown> commit_source=<source>`.
With `--json` it prints
`{"commit", "commit_source", "vcs_revision", "dirty", "go_version", "vcs_time"}`.
Run it after `make install` to check that the installed binary matches the
commit you meant to deploy.

`commit_source` says where `commit` came from:

- `build_flag`: the `COMMIT` variable passed to `make install`.
- `vcs`: the revision Go stamped from the checkout (Go build info).
- `none`: neither was available.

The `COMMIT` variable is optional and defaults to empty. When set, the install
build links it in (`-ldflags '-X main.buildCommit=<COMMIT>'`) and it takes
precedence over Go's VCS stamp:

```
make install COMMIT=$(git rev-parse HEAD)
```

When both a `COMMIT` and a VCS revision are present, `commit` is the `COMMIT`
value and the Go-stamped revision is shown as `vcs_revision` (text:
`vcs_revision=<rev>`), so a mismatch is visible. `dirty` and `vcs_time` come
from VCS data only: they are `null` (text: `dirty=unknown`) when only `COMMIT`
supplied the commit, never guessed.

A binary built with neither `COMMIT` nor VCS data prints
`clagentic-gatekeeper commit unknown`; with `--json`, `commit` is `null` and
`commit_source` is `none`. No commit is guessed in its place. The text form used
to be the fixed string `clagentic-gatekeeper dev`.

#### `self-check`

```
$ gatekeeper self-check --config /etc/clagentic/gatekeeper/config.yaml
socket: reachable (/run/clagentic-gatekeeper/identity.sock)
jwks: fresh (264 bytes, identical to /var/lib/clagentic-gatekeeper/jwks.json)
```

`serve` renders the key set once and both serves those bytes and writes
`identity.jwks_path` from them, with no trailing newline added, so the two are
identical by construction. `self-check` fetches the served bytes and compares
them with the file, byte for byte; it does no JSON comparison, so a file that
differs only in whitespace is reported stale. A difference prints
`jwks: stale: ...` with the two lengths and the offset of the first differing
byte. An unreachable socket prints `socket: unreachable: ...`. Either exits 1.
With no key set file named (no `identity.jwks_path` and no `--jwks-path`) the
socket check still runs and the key set line says it was not checked.

`serve` runs on linux only (it needs `SO_PEERCRED` and `/proc`). On other
platforms the module still builds, the client commands (`issue-session`,
`issue-child`) and `mint` work, and `serve` reports that it is linux-only.

Who may ask is decided in-process: see "Who may ask" below. The socket is
created with `identity.socket_mode`, default `0600` (the serving uid only),
which is a second layer behind that check: widening it lets more uids connect
and never gets one of them served. The path never exists with another
mode: `serve` binds a private temporary name in the same directory, sets the
mode there, and only then links it to the socket path.

`serve` refuses to start when anything exists at the socket path (a socket, a
file, a directory, a link) and names it. It never removes or replaces any path,
including its own socket on shutdown and a socket it created in a start that
then failed: telling a stale socket from one a live server is about to use
cannot be done without racing that server. The service manager removes the
socket after a stop (see "Running under a service manager"); otherwise remove a
leftover socket by hand.

The socket is bound through a descriptor on the private staging directory, so
the staging step adds nothing to the path length: any `socket_path` that fits
the 107-byte limit binds, however deep its directory.

### Running under a service manager

The service manager owns the socket directory, and `serve` never unlinks
anything in it. With systemd, `RuntimeDirectory=clagentic-gatekeeper` creates
`/run/clagentic-gatekeeper` owned by the unit's `User=` before each start and
removes it, with the socket and anything under it, whenever the unit stops,
including between an automatic restart and the failure before it. That is what
makes a restart start clean: `serve` refuses to start over a leftover socket.

`serve` resolves the spawn root in this order: `identity.spawn_root`; else the
first `STATE_DIRECTORY` entry (systemd sets it from `StateDirectory=`, as an
absolute path) followed by `/spawn`; else `<socket dir>/spawn`. Leave
`identity.spawn_root` unset under the example unit: its `StateDirectory=` then
holds the spawn root, which survives a restart. A socket directory that is a
RuntimeDirectory is removed on every stop, so a spawn root inside it loses every
session and child delivery directory on each restart. `serve` logs the resolved
root and its source at start, and one warning when the root is volatile (inside a
`RUNTIME_DIRECTORY` entry, or on a tmpfs or ramfs by `statfs`). It still starts.

Migration: a unit that already has `StateDirectory=` and a config with no
`identity.spawn_root` moves to `<StateDirectory>/spawn` at its next restart,
which empties the old root once; a config that sets a persistent
`identity.spawn_root` keeps its value, and `serve-install` removes one that lies
inside the `RuntimeDirectory` (see "Installing and updating the unit").
`serve-restart` prints the spawn root the running serve resolved, its source and
whether it is volatile, read from that process's environment and command line.
`serve` creates the final component of the spawn root when it is missing and
applies the trust-root checks below to it.

[`docs/examples/clagentic-gatekeeper.service`](examples/clagentic-gatekeeper.service)
is a complete unit. The settings that carry the contract:

| Setting | Why |
|---------|-----|
| `User=` / `Group=` | The serving uid. `serve` answers that uid and no other, so it is the uid your agents run as. |
| `RuntimeDirectory=clagentic-gatekeeper`, `RuntimeDirectoryPreserve=no` | The socket directory, created before start and removed on every stop. The default `identity.socket_path` sits in it. Nothing that must survive a restart belongs here, so the spawn root does not (next row). |
| `RuntimeDirectoryMode=0755` | `serve` refuses a socket directory that is writable by group or other. |
| `StateDirectory=clagentic-gatekeeper` | A directory for `identity.jwks_path` and the default spawn root (`$STATE_DIRECTORY/spawn`, with `identity.spawn_root` unset), owned by the serving uid and kept across a stop. |
| `SyslogIdentifier=clagentic-gatekeeper` | The product's log identifier. |

Other service managers need the same two things: the socket directory exists,
owned by the serving uid and not writable by others, before `serve` starts, and
whatever is left in it is removed after `serve` stops. Check a running service
with `gatekeeper self-check`.

The example unit is `Type=simple`, which has no readiness signal, so
`systemctl start` returns before the socket exists and an immediate
`gatekeeper self-check` can report the issuer unreachable. Retry, or wait until
the socket answers a request. The socket file appears before `serve` writes
`identity.jwks_path`, so the file is current only once a request over the socket
succeeds, not when the socket file appears. A consumer that reads `jwks_path`
directly should wait for that answer too: on a first start the file is absent
until then, and after a restart it still holds the previous key set until then.

#### Installing and updating the unit: `serve-install`

`gatekeeper serve-install [--unit <unit>] [--unit-dir <dir>] [--binary <path>] [--config <path>] [--user <user>] [--group <group>] [--backup-dir <dir>] [--force] [--dry-run]`
installs or updates the serve unit from the shipped template and applies the
release's config migrations. Copying the example unit by hand and adjusting it
stays available as the manual alternative. The command asks for no confirmation,
and it never starts, stops, restarts, enables or disables anything: it runs one
`systemctl daemon-reload` when a unit file or drop-in changed, and
`serve-restart` owns the restart.

serve-install does not replace a symlink, since the link would become a regular
file and its target would keep the old content. When the unit, the drop-in or
the config it would create or replace is itself a symlink, to an existing file
or a missing one, it exits non-zero naming that path, with or without
`--dry-run` or `--force`, and writes nothing. Put the file itself at that path
in place of the link and run it again. A link the run would not change is read
through and left as it is. A link in a directory of the path does not matter.

| Flag | Default | Meaning |
|------|---------|---------|
| `--unit` | `clagentic-gatekeeper.service` | The unit to install or update. |
| `--unit-dir` | none | Where a unit that is not installed yet goes. An installed unit's directory comes from `systemctl show -p FragmentPath`. Without systemctl it also names where to read the installed unit. |
| `--binary`, `--user`, `--group` | the installed unit's | `ExecStart=` binary, `User=` and `Group=`. |
| `--config` | `--config` of the installed unit's `ExecStart=` | The config file to migrate. A relative path in `ExecStart=` is resolved against `WorkingDirectory=`; with none the config step is skipped and says so. |
| `--backup-dir` | `serve-install-backups/<UTC timestamp>` beside the config file | This run's backups, mode 0700. |
| `--force` | off | Replace a locally edited unit with the template. |
| `--dry-run` | off | Print a unified diff per file and the migrations that would apply; write nothing, make no backup, run no `daemon-reload`. |

A fresh install (the unit is not loaded) needs `--unit-dir`, `--binary`,
`--config`, `--user` and `--group`.

Every file serve-install writes starts with a marker line, `# serve-install:
sha256=<hash of the rest of the file>`. A file whose hash matches is unmodified
and is rewritten when the template changes, keeping its `User=`, `Group=`,
`ExecStart=` binary and `--config` unless a flag overrides them. A unit with no
marker (copied by hand) or a mismatched hash is locally edited, and is never
rewritten without `--force`. Instead, the settings this release requires and the
unit lacks (`StateDirectory=` and `StateDirectoryMode=`) go in a drop-in,
`<unit dir>/<unit>.d/50-serve-install.conf`, which serve-install owns; the output
says the base unit was left. A second run right after the first writes nothing.

Config migrations run in order, each on the parsed config, which keeps comments
and every other key; blank lines are not kept, and the file is re-indented to two
spaces. The result must load through the loader `serve` uses before it replaces
the file, atomically, with the original mode and owner. Migration 1,
`spawn-root-volatile`, removes `identity.spawn_root` when it lies inside the
unit's `RuntimeDirectory=` (or on a tmpfs or ramfs) and the unit has
`StateDirectory=` after the run, so `serve` resolves `<StateDirectory>/spawn`. A
persistent `spawn_root`, or a unit without `StateDirectory=`, leaves the config
byte for byte unchanged and the output names the migration and why. Migration 2,
`remove-legacy-attestation-keys`, removes `attestation.sidecar`,
`attestation.sidecars` and `attestation.allow_os_user`, which the loader now
refuses (see "Migrating off the sidecar and OS-user providers"). The output
names each key it removed; a config without them is left byte for byte unchanged
and a second run writes nothing.

Before any write, each file the run replaces is copied into the backup directory
and `manifest.json` records every path, its backup (or `created`) and the sha256
before and after. When a backup or `manifest.json` cannot be written, no file is
changed, the backup directory this run created is removed (the error names it if
it cannot be) and the command exits non-zero; a directory that existed before is
never removed. The output ends with the backup directory and the revert
command. A write that fails after an earlier one restores what the run wrote and
reloads before it exits non-zero. Without systemctl the unit step prints one line
and is skipped with exit 0; the config step still runs when a config is named.

`gatekeeper serve-revert --manifest <path> [--force]` restores every replaced
file from the manifest, removes every file the run created and runs one
`daemon-reload`, without a restart. It refuses, writing nothing and exiting
non-zero, when a target's current sha256 is not the manifest's after-hash (the
file was edited since the run) unless `--force` is given. When a path in the
manifest has become a symlink, it exits non-zero naming it and writes nothing,
with or without `--force`: put the file itself at that path in place of the link
and run it again, adding `--force` if its content differs from what the
serve-install run wrote.

The repository's post-merge steps run
`serve-install --binary /usr/local/bin/gatekeeper` after the version readback and
before `serve-restart`, so a merge brings the unit and config of the host to the
release without a hand step.

#### Restarting onto a new build: `serve-restart`

`gatekeeper serve-restart --binary <path> [--unit <unit>] [--expect-commit <sha>] [--wait <duration>] [--socket <path>] [--config <path>]`
brings a running `serve` onto the build you just installed, and proves it. It
asks for no confirmation.

| Flag | Default | Meaning |
|------|---------|---------|
| `--binary` | required | The installed gatekeeper binary the running serve must be. |
| `--unit` | `clagentic-gatekeeper.service` | The systemd unit that runs `serve`. |
| `--expect-commit` | unset | Commit the running serve must report; checked only when set. |
| `--wait` | `30s` | Longest wait for the socket to answer after the restart. |
| `--socket`, `--config` | as for `self-check` | Which socket to wait on. |

Behaviour:

- Unit not installed: prints one line and exits 0; nothing is restarted.
- Unit installed but not active: prints one line and exits 0; the unit is not
  started. The command only ever restarts a unit that is already active.
- `systemctl` not on the host: prints one line saying so and that the unit was
  not restarted, and exits 0. systemd is the only mechanism it drives.
- Unit active: restarts it with `systemctl try-restart`, which restarts only a
  running unit, so a unit that stopped after the active check is not started
  again, and polls the socket until it answers a request
  (`Type=simple` has no readiness signal). No other work runs between the
  restart and that wait. It prints the restart-to-ready duration, then reads
  `MainPID` and runs `/proc/<MainPID>/exe version --json`, the exact image the
  serve process loaded, and compares its commit with `<binary> version --json`
  and with `--expect-commit`. Both commits are printed.
- A commit mismatch, a build with no commit, `MainPID` 0, or a socket that does
  not answer within `--wait` prints a failure line naming what differed and
  exits 1.

The repo's `.clagentic/loadout/config.yaml` runs it as a post-merge step after
the install and `version` readback, with `--expect-commit {merged_sha}`, so a
merge brings the running issuer onto the merged build. Agents that mint through
the socket see it unavailable for the restart-to-ready window only.

### Who may ask

This release serves callers that run as the serving uid, and only those. The
`SO_PEERCRED` uid of each connection is compared in-process with the serving
uid before anything is issued:

- a peer with the serving uid is served;
- any other uid receives `peer_uid_refused`, one constant message, and nothing
  is created for it;
- the peer's primary gid and supplementary groups are not consulted.

Normatively, this check, not file permissions, is the access boundary. Socket
mode, the socket directory and its ancestors are defense in depth only; a
deployment must not rely on them to exclude a uid.

`serve` issues no human assertions at all. Human requires a positive signal
that a same-uid process cannot produce by omitting or setting a request field
or its own argv, and this release has no such signal: every agent on a host
runs as the serving uid. The former `identity.operator_uid`,
`identity.operator_name` and `identity.operator_roles` keys are removed; a
config that still carries them has them ignored, and `serve` logs one
deprecation line at start naming each such key, saying it has no effect and
that `serve` issues no human assertions. Origin `human` is refused with
`origin_forbidden`. Serving callers under other uids (allow-lists, handing
delivery directories to a foreign uid) is tracked in lr-767925.

A served peer may name any definition: a definition's roles are a ceiling,
not a grant, and a consumer's own entitlement still decides what is granted.
Per-definition authorization (limiting which uids may name which definition)
is not implemented. Each definition's `trust_boundary` key is parsed and
carried but **not yet enforced**: no decision reads it. Enforcing it as a
per-definition allow-list is tracked as follow-up work.

### Trust roots

`serve` acts on, and decides from, only filesystem state that no uid other than
the serving uid and root can write. At start it verifies each trust root and
refuses to start, naming the path, when any check fails:

- the signing key's directory, `identity.definitions_dir`, `identity.spawn_root`,
  the socket's directory and the directory of `identity.jwks_path`;
- each must be owned by root or the serving uid, and neither it nor any
  ancestor may be writable by group or other. An ancestor with the sticky bit
  (a shared temporary directory) is accepted; the root itself never is;
- every regular `*.md` file in `identity.definitions_dir` must likewise be owned
  by root or the serving uid and not writable by group or other, because
  whoever can edit a definition chooses the roles it grants (a definition that
  changes after start is re-checked when it is loaded);
- a path with a symbolic link anywhere on it is refused: configure the real path;
- only the final component of the spawn root and of the socket directory is
  created when missing; any other missing directory is an error.

Each directory on the way is opened as an `O_PATH` descriptor, so an ancestor
that is traversable but not readable (mode `0711`) is accepted and the owner and
mode checked are those of the inode actually opened.

Everything `serve` later reads, writes, chmods or removes is reached
through a handle opened from a verified directory. Stale delivery directories
are aged by the creation time `serve` encoded in each directory's name, never
by the metadata of a directory the peer can change, and are removed relative to
the spawn root handle opened at start. Delivery directories belong to the
serving uid, so removing them needs no extra privilege.

### Public errors

Every refusal carries a stable `error` code and one constant message per code.
No message includes a uid, pid, path, name the client sent, or parser text; the
detail goes to the server log only. The codes are `bad_request`,
`peer_unattested`, `peer_uid_refused`, `runtime_mismatch`, `origin_forbidden`,
`definition_unknown`, `parent_invalid`, `parent_expired`, `parent_unknown`,
`uid_mismatch`, `parent_pid_mismatch`, `parent_exe_mismatch`, `lifetime_empty`, `spawn_dir` and
`internal`.

### Who gets what

- Every served peer, whatever fields its request carries or omits: grade
  `workload`, subject `runtime:<id>`; `act.sub` is `agent:<definition>` when
  `--definition` is given, else `runtime:<id>`. Roles are the definition's, else
  `identity.runtime_roles`. The default origin is `trigger`. The runtime id is
  read from the peer's executable (for an interpreter, its script name). Origin
  `human` is refused for every uid, and a child is never human: it inherits its
  parent's subject, and no parent is human.
- A definition must exist in `identity.definitions_dir`; its roles are the
  ceiling. Adding a file is enough; no gatekeeper config edit and no roster.
- `issue-child` requires a parent token this server issued, still unexpired,
  to the very process (pid and start time) now asking. The child is grade
  `harness`, its roles are the definition's roles intersected with
  `identity.delegable_roles` and with the roles of the parent token, so
  delegation never widens: a child can never hold a role its parent lacks,
  whatever the definition or `delegable_roles` allow. Its `exp` never exceeds
  the parent's. The response lists every policy that dropped a role
  (`identity.delegable_roles`, `parent_token.roles`) with the roles each
  dropped.
- Every assertion gets its own delivery directory under `identity.spawn_root`
  (mode 0700, owned by the serving uid, which is the peer's uid, with
  `identity.jwt` and `tmp/`), and the `dir` claim is bound to it.

**The runtime id is self-asserted attribution within the peer uid.** It is
derived from the peer's executable and command line, and any process can set
its own argv, so a same-uid process can always present any runtime id it
likes. The uid is the trust boundary, not the runtime id. Therefore, and
normatively: no role, role ceiling, or human-versus-workload decision may
depend on the runtime id or on any other argv-derived field or request field; it appears only
in `rt.id` and in the `runtime:<id>` subject or actor of a workload assertion
for attribution and audit. `identity.runtime_roles` is one list applied to
every runtime session regardless of its id and is never keyed by a runtime
name. Consumers must not grant anything on the strength of a `runtime:<id>`
value alone.

**What a grant rests on.** Normatively, no grant depends on a value derived
from `/proc`. Roles, grade, human versus workload, and the owner of the
delivery directory follow the `SO_PEERCRED` uid and the definition file only.
`issue-child` binds a parent token to the `SO_PEERCRED` uid and refuses with
`uid_mismatch` when the asking uid differs (a case a peer-uid check already
excludes while only the serving uid is served); the pid and process start time are
compared as well, as defense in depth. `sub` and `act.sub` of the form
`runtime:<rt>` are attribution-grade: self-asserted within the peer uid, and
not a basis for any decision.

`/proc` failures are fail-closed. If `/proc` cannot be read for a peer, if no
runtime id can be derived from it, or if a declared runtime id differs from
the derived one (`runtime_mismatch`), the request is refused and nothing is
granted. Accepted residual: a pid reused before the first `/proc` read can make
the derived runtime id describe the wrong process. That affects attribution
only, never roles, grade or ownership, because those do not read `/proc`.

### Signing key

```bash
(umask 077 && openssl genpkey -algorithm ed25519 -out identity-key.pem)
```

The umask is set before the file exists, so it is created mode 0600 and is never
readable by anyone but its owner, at any instant. A `chmod` after the write
would leave a window in which a permissive umask exposes the private key.

The published key set holds the current signing key, then any
`identity.retired_keys`.

#### Rotating the signing key

A token signed by the previous key must keep verifying until its `exp`, which
is at most `session_ttl_seconds` (43200) after it was issued. To rotate:

1. Create the new key as above and point `identity.key_path` at it.
2. Add the old key's public JWK, taken from the key set `serve` published, to
   `identity.retired_keys` (`kty`, `crv`, `x`, `y` for EC, `kid`, `alg`; a
   `use: sig` member is accepted).
3. Restart `serve`. The key set now lists the new key first and the old one
   after it; new assertions are signed by the new key and an assertion the old
   key signed still verifies. A retired key never signs.
4. After the longest lifetime an old assertion can have has passed, remove the
   entry.

Retired keys are inline public keys and nothing else: there are no retired key
files. `serve` refuses to start, naming the `retired_keys` entry, when an entry
carries a private member (`d`) or any member outside the list above, lacks a
required member, repeats another entry's `kid`, has a `kid` that is not the RFC
7638 thumbprint of its key (the error prints the one it should be), or is the
current signing key. The private, unknown, missing and repeated-`kid` cases are
judged when the config loads; the thumbprint, the curve and the current-key
check need the key, so they are judged when `serve` loads the signing key, a
step later in the same start.

### Issuer-only and combined configs

A config with only the `identity:` section starts `serve` without any
`github`, `broker` or `roles` section; `gatekeeper mint` then reports that
minting is not configured. A config with both runs both, and `mint` behaves as
it did before.

### Config that is refused now and loaded before

No config key was removed. These inputs were accepted and silently
misbehaved or silently did nothing; each is now refused, naming the key or flag:

- a relative path in `identity.socket_path`, `jwks_path`, `key_path`,
  `definitions_dir` or `spawn_root` was already refused; the same rule now
  covers `attestation.configured.source` (type `file`), and the socket flags of
  `serve`, `issue-session`, `issue-child`, `hook process` and `self-check`;
- an `identity.socket_path` or `--socket` longer than 107 bytes;
- `github.owner` was never read. `gatekeeper mint --repo owner/name` now refuses
  an owner that differs from it. A bare `--repo name` is resolved against it, and
  is refused, before any broker or GitHub call, when `github.owner` is unset:
  pass `owner/name` or set the key. If the key still holds the placeholder from an
  old copy of the example, set it to the real owner;
- a mint for a repository the App installation does not cover now fails with
  `REPO_NOT_IN_INSTALLATION` (GitHub's 422 "does not exist or is not accessible to
  the parent installation"), naming the repository: the repository name is the
  likely cause, not the installation. Every other GitHub error from the token
  call keeps its own class and now names the HTTP status, the endpoint path and
  `X-GitHub-Request-Id` (`none` when GitHub sent none), with the response body
  capped at 512 bytes;
- `config_schema_version` was never read. A value above 2 is now refused; an
  unset or lower value loads as before;
- an `identity` section that arrives through a YAML merge key or anchor is now
  seen as present; before, only a literal top-level `identity:` key was;
- a relative `mint_record_path` (see below).

### Unknown config keys are named, not refused

A key that no setting declares, such as a misspelled one, used to be dropped
without a word. Every command that loads the config (`mint`, `mint-a2a`,
`serve`, `issue-session`, `issue-child`, `self-check`) now writes one line to
stderr for each such key and keeps going; an unknown key never refuses the
load, changes stdout or changes the exit status:

```
config: unknown key identity.socket_pth has no effect; check its spelling against config.example.yaml
```

The key is named by its full path, with list items as `[i]`
(`attestation.assertion.issuers[1].isss`). The walk follows the YAML the decoder reads,
so a key that arrives through a merge key (`<<`) or an anchor is checked where
it lands, and `<<` itself is never reported. The names of the entries under
`roles` and `a2a_mapping` are yours to choose; the keys inside each entry are
checked. `roles.<name>.permissions` is free-form. A top-level key that only
holds an anchor the document then uses is a place to define it, not a setting,
and is not reported. The removed `identity.operator_*` keys keep their own
warning and are not reported twice. The removed `attestation.sidecar`,
`attestation.sidecars` and `attestation.allow_os_user` keys are not unknown
keys: they refuse the load (see "Migrating off the sidecar and OS-user
providers"). A config with no unknown key writes
nothing, so a caller that requires an empty stderr from `mint` is unaffected.

## Migrating off the Claude Code hook adapter

Two commands were removed: `gatekeeper hook claude-code <event>` (every event:
`session-start`, `subagent-start`, `pre-tool-use-bash`, `subagent-stop`,
`user-prompt-submit`) and `gatekeeper hooks-install`. Running either now exits 1,
prints one line on stderr that says what to delete or stop calling, writes
nothing to stdout and touches no state directory or settings file. A runtime
reads exit 1 from a hook as a non-blocking error, so a registration that was not
removed does not stop a tool call; it only reports the error on every event until
it is removed.

An entry whose command has `--compose <path>` is the exception. The adapter ran
the hook at `<path>` and passed its refusals on. That hook stops running as soon
as the new version is installed, before any entry is deleted, so register it on
its own BEFORE you install. The line the removed command prints for such an entry
names the path.

### Removed flags

| Removed from | Flags |
|--------------|-------|
| `hook claude-code` | `--socket`, `--config`, `--state-dir`, `--mode`, `--origin`, `--refresh-below`, `--compose`, `--upstream-timeout`, `--timeout`, `--allow-rewritten`, `--exempt-command`, `--exempt-command-arg`, `--deliver-command` |
| `hooks-install` | `--runtime`, `--settings`, `--socket`, `--config`, `--state-dir`, `--mode`, `--origin`, `--refresh-below`, `--compose`, `--allow-rewritten`, `--exempt-command`, `--exempt-command-arg`, `--deliver-command`, `--binary`, `--timeout`, `--remove`, `--dry-run` |
| the live harness (`make live-test`, `cmd/livetest`) | `--runtime-cli` (and the variable `GATEKEEPER_LIVETEST_RUNTIME_CLI`), `--runtime-env`, `--no-runtime`, `--require-runtime`, `--nested-sandbox`, `--runtime-attempts`, `--runtime-timeout` |

The harness no longer drives an agent runtime, so nothing replaces its flags: a
gate command that still passes one exits non-zero, and the flag has to be deleted
from it.

### What to do

1. BEFORE you install the new version: if a `PreToolUse` entry's command has
   `--compose <path>`, register the hook at `<path>` on its own. It stops running
   when the new version is installed, not when the entry is deleted.
2. Remove the registrations by hand. In each Claude Code settings file (user,
   project or local `settings.json`) that registers them, delete the `hooks`
   entries whose command runs `gatekeeper hook claude-code` (`SessionStart`,
   `UserPromptSubmit`, `SubagentStart`, `SubagentStop`, `PreToolUse`) and the
   allow rule `Bash(export CLAGENTIC_IDENTITY_DIR=*)` if it was added. Entries
   and rules that other tools wrote stay as they are. `hooks-install --remove` no
   longer does this.
3. Stop calling `hooks-install` from any script or installer that runs it.
4. Delete the hook state directory if you like; nothing reads it any more. It is
   the `--state-dir` in the entries, by default `clagentic-gatekeeper/hooks` under
   the user cache directory.
5. Take identity from `attestation.configured` instead (see "Configuring your own
   attestation source (layer 1)"). A hook of your own, which reads the runtime's
   payload, exports the subject, the agent id and the session id into the
   environment of the process that runs `gatekeeper mint`, and the config names
   those variables:

   ```
   gatekeeper config set --config <path> \
     attestation.configured.type=env \
     attestation.configured.source=<subject variable> \
     attestation.configured.agent_id_source=<agent id variable> \
     attestation.configured.session_id_source=<session id variable>
   ```

   An identity from this layer has grade `harness`. List each subject in the
   `entitled_identities` of the roles it may mint. A role with
   `min_grade: workload` refuses it.

`gatekeeper hook process`, `render-agent`, `serve`, `issue-session`,
`issue-child` and `mint` are unchanged.

### What does each job now

| The adapter did | What does it now |
|-----------------|------------------|
| Issued an assertion for each session, and for each subagent whose type the issuer had a definition for | Nothing, for a runtime you start yourself. `mint` takes the identity, with the agent and session ids, from the variables your hook exports, so it needs no assertion to decide or to record. Two things do need one and are not available to such a session: `mint-a2a`, and a role with `min_grade: workload`. A launcher that needs them starts the runtime through `hook process`; `issue-session` and `issue-child` remain for tooling of your own. |
| Delivered `CLAGENTIC_IDENTITY_DIR` into Bash commands (in `enforce` mode; the default `warn` mode rewrote nothing) | Nothing rewrites a command, and a configured identity needs no delivery: `mint` reads the variables from its own environment, where your hook and runtime put them. A runtime started by a launcher that applies the `hook process` line has the variable in every command it runs. The options that shaped the rewrite (`--mode`, `--deliver-command`, `--exempt-command`, `--exempt-command-arg`, `--allow-rewritten`) have nothing left to act on: no argument is appended to a command and no command is allowed by a hook of gatekeeper, so the runtime's own permission rules apply to every command. |
| Asked for a new session assertion at a new prompt, when less than `--refresh-below` of the old one was left | Nothing. A configured identity does not expire. An assertion from `hook process` lasts `identity.session_ttl_seconds` (at most and by default 12 hours). After that, a `mint` that verifies assertions refuses it, with no fallback to the configured source, until the runtime is started again. This is accepted because gatekeeper cannot change the environment of a running process. |
| Asked again after `serve` restarted and its spawn root was removed | Nothing for a running runtime: its directory is gone, so a `mint` that verifies assertions refuses until the runtime is started again. Each `hook process` call after the restart gets a new directory. This is accepted because keeping `identity.spawn_root` somewhere a restart does not remove avoids the loss (see "Running under a service manager"), and a configured identity does not depend on `serve`. |
| Left a stopped subagent's directory in place until it expired; it removed nothing when the subagent stopped | Unchanged: `serve` removes any delivery directory older than 24 hours, at start and hourly, including ones the adapter left. |
| Registered itself in a settings file | Nothing. You add and remove the entries of your own hook, so gatekeeper no longer edits a file the runtime owns. |
| Ran another Bash-rewriting hook first and passed its refusals on (`--compose`) | Nothing, from the moment the new version is installed. Gatekeeper rewrites no command, so there is nothing to combine it with: register that hook on its own before the install (step 1). |

Config: no key was read only by the removed commands, so no key is retired or
refused by this change. The adapter took its settings from its own command line
(the state directory, the mode, the refresh interval and the Bash-rewrite
options). The one setting it could read from a config, `identity.socket_path`, is
still read by the other client commands.

## Editing the mint config (`gatekeeper config`)

`gatekeeper config set` and `gatekeeper config get` change and read a small,
fixed set of keys in the config file, so a scripted or reviewed step can set
identity configuration without a hand edit.

```
gatekeeper config set --config <path> [--check] [--if-unset] KEY=VALUE...
gatekeeper config get --config <path> [--json] [KEY...]
```

`--config` is required: a writer has no default file.

### Keys

| Key | Value |
|-----|-------|
| `attestation.configured.type` | `env` or `file` |
| `attestation.configured.source` | the variable name (`env`) or the absolute file path (`file`) |
| `attestation.configured.agent_id_source` | a variable name; `env` type only |
| `attestation.configured.session_id_source` | a variable name; `env` type only |
| `roles.<role>.entitled_identities` | the whole list, as a YAML flow sequence: `[a, b]` |
| `roles.<role>.min_grade` | `workload` or `harness` |
| `mint_record_path` | an absolute file path; turns [the mint record](#the-mint-record) on. A relative path is refused naming the key |

Any other key is refused, and the refusal names the supported keys. A role
that is not in the file is refused: the command does not create roles. An
empty value on a scalar key (`roles.<role>.min_grade=`) removes the key. A list
is replaced as a whole; its order is kept, a duplicate or empty entry is
refused, and `[]` is allowed. A list may carry the plain subject next to the
prefixed one (`[agent:name, name]`): each attestation provider matches the form
it produces, so one list serves both.

### What a run does

1. The file must load through the same loader every command uses. A symlink is
   refused, since a rename would replace the link and not the file it points
   to; pass the file it points to as `--config` (`config migrate` does the
   same). The edited document must load too, and `min_grade` must be a known
   grade, or nothing is written.
2. One line per key, in the order given: `KEY: OLD -> NEW`, or
   `KEY: unchanged (VALUE)`. An absent key reads `(unset)`.
3. When no key changes, nothing is written: no file, no backup, no temporary
   file, and the modification time stays.
4. Otherwise the prior bytes are saved to `<path>.bak-<UTC stamp>` (such as
   `config.yaml.bak-20060102T150405Z`) with the file's mode, the new document is
   written to a temporary file in the same directory, flushed to disk and
   renamed over the file, keeping its mode and owner, and the file is read back
   through the loader. When a key does not read back as requested, the prior
   bytes are restored and the command exits non-zero naming the key.

`--check` does the validation and prints each line prefixed with `check: `,
then writes nothing. It exits 0 whether or not a change is pending, so a caller
that needs to know compares the lines.

```
$ gatekeeper config set --config /path/to/config.yaml --check \
    attestation.configured.type=env attestation.configured.source=IDENTITY_VAR \
    roles.builder.entitled_identities='[agent:name, name]'
check: attestation.configured.type: (unset) -> env
check: attestation.configured.source: (unset) -> IDENTITY_VAR
check: roles.builder.entitled_identities: [agent:name] -> [agent:name, name]
```

`--if-unset` keeps a value a key already has and sets only the keys the file
leaves unset, so a step that runs on every install can turn a setting on without
replacing an operator's choice. A kept key prints `unchanged`.

Comments in the file are kept. The file is re-encoded, so indentation is
normalised to two spaces and a changed list is written in flow style.

`config get` prints one `KEY: VALUE` line per key, or just the value when one
key is named. With no key it prints every readable key: the four
`attestation.configured` keys, then both role keys for each role in the file,
then `mint_record_path` when the file sets it. `--json` prints one object, with `null` for an unset key. These are the only
values it prints.

Exit status: 0 on success, 1 when a value, a key or the file is refused, 2 for
a usage error such as a missing `--config`.

### Migrating a config

```
gatekeeper config migrate --config <path> [--check]
```

Applies the release migrations that need no serve unit (today
`remove-legacy-attestation-keys`) to any config file, including one this build
refuses to load. It prints one line per migration and then what happened to the
file. When something changes it saves the prior bytes to
`<path>.bak-<UTC stamp>` and replaces the file as `config set` does: same mode
and owner, then read back through the loader, with the prior bytes restored if
that fails. The file is re-encoded, so comments are kept and indentation is
normalised to two spaces.

Nothing is written when there is nothing to migrate, under `--check`, or when
the result would not load. Exit status: 0 on success, 1 when the file is refused
or cannot be written (it is left as it was, and stderr says why), 2 for a usage
error.

### No reload

`gatekeeper mint` loads its config on every call, so a changed key applies to
the next mint. `gatekeeper serve` reads only the `identity` section, once at
start, and none of the keys above; changing them needs no serve restart or
reload.

## The mint record

When a GitHub App write is denied, the question is what the App was actually
granted. `gatekeeper mint` can append one JSON record per mint, success or
failure, to a file, so the answer is there afterwards.

It is **off by default**. Set `mint_record_path` in `config.yaml` to an absolute
path to turn it on; with the key absent no file is written and `mint` behaves
exactly as before (same stdout, stderr and exit code). A relative path is refused
at load, naming the key.

```yaml
mint_record_path: /absolute/path/to/mint-records.jsonl
```

The operator picks the path; the one above is a placeholder.

The file is created `0600` and opened for append; each record is one line,
written in a single call. The parent directory must exist. Gatekeeper does not
rotate the file: rotate or truncate it from outside (logrotate with
`copytruncate`, or move it aside and let the next mint create a new one).

A record that cannot be written never changes the mint: the token, the error and
the exit code are the mint's own, and stderr carries a line
`mint record not written: ...` naming the file.

`gatekeeper mint-a2a` appends to the same file when the key is set, one line per
decision, permitted or refused, with `command` `mint-a2a`, the `caller`
(`subject`, `source`, and `grade` when present), the requested `audience`, the
`outcome` and, on a refusal, a `failure_category`. A refusal before the decision
(a config error, a missing `--audience`) writes nothing. The same rules apply:
off when the key is unset, no token material, and a failed write never changes
the result.

### Summarising the record

```
gatekeeper mint-record summary (--config <path> | --file <path>) [--since <duration or RFC 3339>] [--json]
```

The summary reads the file and nothing else: it never writes, rotates or
truncates it, and contacts no broker or GitHub. `--config` reads
`mint_record_path` from that config; `--file` names the record directly. Exactly
one of the two is required. `--since` is the start of the window, a Go duration
back from now (`24h`) or an RFC 3339 time; without it the whole file is read.

It prints the file, the window, the total records in it, the count of lines it
could not read (not JSON, or no RFC 3339 `time`; they are counted, skipped and
never fatal; blank lines are skipped and not counted), and then the counts grouped by `command` (`mint` first, then
`mint-a2a`), within each command by `caller.source` and by subject within each
source, and by `outcome`. A record with no caller is counted in the
`(no identity)` source. `--json` prints the same numbers as one object.

| Exit | Meaning |
|------|---------|
| 0 | summarised, including a file with no record in the window |
| 1 | refused: the config does not load, or the file cannot be read |
| 2 | usage error: neither or both of `--config` and `--file`, a bad `--since` |
| 3 | no record to read: `mint_record_path` is unset in the config, or the file does not exist; nothing is printed to stdout |

Exit 3 is its own status so that "the record is off" is never taken for "no
mints happened".

### Fields

| Field | Meaning |
|-------|---------|
| `time` | RFC 3339, UTC |
| `command` | the command that wrote the line: `mint` or `mint-a2a`; a line written before this field existed has none and reads as `mint` |
| `role` | the role requested; for `mint-a2a`, the A2A caller role the policy resolved, absent when none was |
| `audience` | `mint-a2a` only: the peer audience requested |
| `caller` | the attested identity: `subject`, `source`, and `grade` when it came from an assertion or the configured provider, plus `agent_id` and `session_id` when a configured env identity carries them (each omitted when absent); absent when no identity resolved |
| `app_slug` | the App slug read from the broker |
| `installation_id` | the installation id read from the broker |
| `requested_repositories` | the repositories the token was scoped to (`[]` for all) |
| `requested_permissions` | the permissions gatekeeper asked GitHub for, [optional ones](ROLES.md#optional-permissions) included, also when a second request left them out |
| `outcome` | `ok` or `error` |
| `failure_category` | on error only, see below |
| `status` | the HTTP status GitHub answered with |
| `request_id` | GitHub's `X-GitHub-Request-Id`, the handle GitHub support looks a call up by |
| `permissions` | on success, the permissions GitHub actually granted |
| `missing_optional_permissions` | on success, the [optional permissions](ROLES.md#optional-permissions) of the role the token does not hold; left out when none is missing |
| `repository_selection` | on success, `all` or `selected`, as GitHub returned it |
| `expires_at` | on success, when the token expires |
| `token_fingerprint` | on success, the first 16 hex characters of the SHA-256 of the token |

Fields that do not apply to a mint are left out. A refusal records how far the
mint got: an entitlement refusal has the caller but no installation id.

`failure_category` is one of:

| Category | Meaning |
|----------|---------|
| `repo_not_in_installation` | GitHub refused a requested repository as not covered by the installation (HTTP 422) |
| `github_api` | any other non-2xx answer from GitHub; `status` and `request_id` say which |
| `github_response` | GitHub answered 2xx but gatekeeper could not parse the body (malformed JSON, unparseable `expires_at`); `status` and `request_id` say which answer |
| `transport` | GitHub was not reached, or its answer was not read; there is no status |
| `broker` | an App id, installation id, key or slug could not be read from the broker, or was unusable |
| `entitlement` | the attestation or the role refused, before any GitHub call |
| `config` | the request or the configuration cannot mint: unknown role, no App-slug binding, slug mismatch, a refused `--repo` |
| `deadline` | the mint's time budget (`mint_deadline`) ran out; there is no status. Takes precedence over the category the interrupted step would have had |

### What is never recorded

A record has no field for the token, the App private key, the signed JWT or any
broker secret, so none can appear. The fingerprint is a prefix of a hash, not
the token and not recoverable from it; it lets you tell whether two records
describe the same token. Treat the file as operational data anyway: it names
callers, roles and installations. It covers `gatekeeper mint` and `gatekeeper
mint-a2a`; `mint-a2a` also keeps its own audit line on stderr.

## The mint deadline

`gatekeeper mint` and `gatekeeper mint-a2a` run under a time budget. Every
broker (OpenBao, Vault) and GitHub call is bound to it, and each uses an HTTP
client whose timeout is the time left in the budget, so a stalled endpoint ends
the mint instead of hanging it.

```yaml
mint_deadline: 12s        # optional; a Go duration
mint_phase_timing: true   # optional; default off
```

`mint_deadline` defaults to `12s` when absent, chosen to sit below the 15 s a
typical calling helper allows, so the stall is reported here with its phase
before the caller gives up. Set it below your caller's own budget. Zero,
negative or unparsable values (including a number with no unit, such as `12`)
are refused at load with a message naming `mint_deadline`.

When the budget runs out the mint exits non-zero and stderr names the phase
that was running and the elapsed time:

```
mint: deadline of 12s exceeded in broker read kv/app-id after 12.001s (phase ran 11.4s): ...
```

The phases are `attestation`, `broker login`, `broker read <path>`, `GitHub
token POST` and, for `mint-a2a`, `a2a jwt login` and `a2a oidc token read`. A
refusal for the deadline is written to the [mint record](#the-mint-record) with
`failure_category` `deadline`.

With `mint_phase_timing: true` each finished phase also prints
`gatekeeper timing: <phase> <duration>` to stderr. It is off by default so a
normal mint's stdout, stderr and exit code are unchanged for callers that match
on them; the deadline line above is printed regardless, because it only appears
on a failure.

## Summary

| Layer | What it answers | Config | Fails closed? |
|-------|------------------|--------|----------------|
| 1. Attested identity | Who is asking | `attestation.assertion` / `attestation.configured` in `config.yaml` | Yes — a broken provider is a hard error, not a silent fallthrough, and a caller neither identifies is refused |
| 2. Role entitlement | What that identity may mint | `roles.<name>.entitled_identities` in `config.yaml` | Yes — empty/absent list refuses to mint (see [`docs/ROLES.md`](ROLES.md)) |
| 3. Credential grantor | What credentials the role gets | Secret broker (`broker.*` in `config.yaml`) | N/A — reached only after 1 and 2 pass |
| 2a. A2A caller entitlement (`a2a_mapping`, lr-0ae541) | Which A2A role and peer audience(s) an A2A caller identity may request | `a2a_mapping` in `config.yaml` (`internal/a2apolicy`) | Yes — absent/empty mapping refuses every request; additive, off by default, no effect on layer 2 above |
| 3a. A2A issuance (`a2a_provider`, lr-890fae) | OpenBao B3 issuance surface `gatekeeper mint-a2a` brokers through once 2a permits | `a2a_provider` in `config.yaml` (`internal/a2atoken` / `internal/a2amint`) | Yes — unconfigured/partial stanza refuses with a config error; reached only after 1 and 2a pass; additive, off by default, no effect on `gatekeeper mint` |

If you set up nothing beyond the defaults, layer 1 has no identity source and
layer 2 is fully closed (no role has default entitlements). Both are
deliberate: a bare install cannot mint anything until you configure a real
identity source and real entitlements — and if you configure real
attestation, a misconfiguration there will tell you loudly rather than
quietly degrading to a weaker source.
