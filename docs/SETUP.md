# Setup — attested identity and the trust model

This doc is for a consumer setting up Gatekeeper for the first time. It covers
one specific piece of the setup: how Gatekeeper decides *who is asking* before
it decides *what they're allowed to mint*. Get this wrong and you either fail
closed with no obvious reason, or you run on the built-in fallback thinking
you configured something stronger.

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
   `config.yaml`. Takes precedence over the layers below when set. See below.
2. **Sidecar adapter** — reads a per-spawn or per-session identity file
   written by an external harness, when configured and present. Gatekeeper
   does not assume any specific harness exists.
3. **Built-in fallback** (deprecated) — the OS-reported invoking user. Off by
   default; it is appended only under the opt-in
   `attestation.allow_os_user: true`. See "The built-in fallback" below.

The order is fixed by `NewChain` and is not configurable. What *is*
configurable is whether layers 0, 1, 2 and 3 exist at all — an unconfigured
layer is omitted from the chain, not stubbed in.

## Identity Assertion provider

The assertion provider lets `gatekeeper mint` take the caller's identity, roles
and grade from the signed Identity Assertion defined in
[`identity-contract.md`](identity-contract.md), instead of a name that a sidecar
file or environment variable merely states.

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
   (`ErrNoIdentity`) and the configured provider, sidecars and, under the
   `allow_os_user: true` opt-in, the OS-user fallback answer exactly as without
   it.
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
  or `attestation.configured` is configured, so a deployment with neither sees
  the output it saw before.

An identity from the configured provider (see "Configuring your own attestation
source") has grade `harness`, is entitled by `entitled_identities`, and is
subject to `min_grade`: a role with `min_grade: workload` refuses it, naming the
required and actual grade, before any broker read. It is audited and returned
by `--json` like an assertion identity.

An identity from a sidecar or the OS-user fallback is entitled exactly as
before, by `entitled_identities`; `min_grade` does not apply to it and it has no
grade.

A spawned subagent whose mint runs in the per-spawn domain tries the assertion
first, then the configured provider, then its per-spawn sidecar; a miss on all
three still refuses. When the configured provider answers, the sidecar is not
read.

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
fall through to the sidecar or built-in layers.

In practice this means: a misconfigured attestation source fails closed. You
will see an error, not a silent downgrade to a weaker identity source. This
is intentional — a deployment that believes it configured real attestation
must never unknowingly end up running the built-in fallback because its real
config was broken.

## Configuring your own attestation source (layer 1a)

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
  Once the subject variable (or file) answers, mint never falls through to a
  sidecar or the OS user in any local mint domain: an identity that is not
  entitled is refused, not replaced. With the subject empty or unset the layer
  declines and resolution continues as before.
- **Migration.** `min_grade` previously did not apply to a configured identity.
  A deployment that combines `attestation.configured` with a role whose
  `min_grade` is `workload` now has that role refused for configured identities
  (they are `harness`); lower the role's `min_grade` or deliver an assertion.
  The `--json` `identity` block and the stderr audit line now also appear when
  only `attestation.configured` is set.
- `type: file` — Gatekeeper reads the attested identity from the file at
  `source` (trimmed of whitespace). Suitable when your harness writes the
  invoking identity to a known file outside the process environment.
- `type: ""` (empty/omitted) — layer 1a is disabled entirely; resolution
  falls through to the sidecar layer, then the built-in fallback.

There is also a sidecar layer (`attestation.sidecars`: a list of `dir`,
`file_prefix`, `session_id_env` entries), for a harness that writes a
per-spawn or per-session identity file. All three fields are required
together within an entry — a partially configured entry is treated as
disabled, not guessed at. This is documented in `config.example.yaml`; most
consumers configuring their *own* attestation source will use `configured`,
not `sidecars` (the sidecar path exists for a harness that writes a
per-spawn identity file external to Gatekeeper — see "Wiring your agents"
below if you are building that harness yourself).

The generalized read contract this layer implements — spawn-scoped vs.
session-scoped sidecar classes, spawn-first resolution order, fail-closed
handling of a miss, and symlink-safe reads — is specified independently of
Gatekeeper's own naming in
[`docs/SIDECAR-READ-CONTRACT.md`](SIDECAR-READ-CONTRACT.md). That doc treats
Gatekeeper's deployed `attestation.sidecars` config and
`internal/attestation/sidecar.go` as one worked example, not as required
naming for any other consumer implementing the same contract.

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
`serve-restart`, `serve-install`, `issue-session`, `issue-child` and the `hook`
commands do not use this chain. `serve-restart`'s spawn-root report applies
the chain to a running `serve` that was started with no `--config`, using that
process's own environment and working directory.

### Migration

Gatekeeper does not read a bare `GATEKEEPER_CONFIG` variable. A caller that
reads it should switch to `CLAGENTIC_GATEKEEPER_CONFIG`. A caller that relies on
`./config.yaml` keeps working and prints the deprecation line; move the file to
the user or system path, or pass `--config`, to silence it.

## The built-in fallback — off by default

The **built-in fallback** is the OS-reported invoking user
(`os/user.Current()`), i.e. whatever Unix/Windows account the `gatekeeper`
process happens to be running as.

**Deprecated, and off by default.** If you configure nothing under
`attestation:`, no layer can identify a caller and every mint is refused as an
unresolvable identity; nothing is printed and no credential is read. The
fallback is appended to the chain only when you set
`attestation.allow_os_user: true`, and each mint it answers then logs a warning
on stderr. Set it only while a caller is not yet covered by an assertion,
`attestation.configured` or a sidecar, and remove it once they all are. The
opt-in itself is removed in a later release.

The fallback's "identity" is only as strong as whatever account runs the
process. On a shared host, or a container image where every agent runs as the
same user, it cannot distinguish one caller from another, which is why it is no
longer a default.

**The risk this doc exists to head off:** a consumer who sets
`attestation.allow_os_user: true` instead of `attestation.configured` (or
`attestation.sidecars`) is running the built-in fallback, not real attestation,
and mint appears to work normally. If your entitlement model
(`roles.<name>.entitled_identities` in [`docs/ROLES.md`](ROLES.md)) depends on
distinguishing individual agents or callers, you need `attestation.configured`
(or a working sidecar) pointed at a real per-caller identity source. The
built-in fallback alone will not give you that.

## Wiring your agents

The sections above describe how Gatekeeper *resolves* an attested identity.
They do not describe how that identity gets there in the first place —
that's a harness you build, external to Gatekeeper. This section is the
generic contract for that harness: write your own agent orchestration
against it and the sidecar layer above will resolve correctly for every
mint your agents perform, without reading any Gatekeeper source.

### 1. The per-spawn sidecar write pattern

Each time your harness spawns an agent, have the spawn-start step write one
identity file, named and located so that concurrent spawns of different
agents never collide:

```
<dir>/<file_prefix><spawn_id>
```

- `<dir>` and `<file_prefix>` are whatever you configure in the matching
  `attestation.sidecars` entry (see `config.example.yaml`).
- `<spawn_id>` must be unique **per spawn**, not per session. If two agents
  run concurrently under the same session (for example, a lead dispatching
  two subagents at once), a session-keyed filename would have the second
  spawn overwrite the first agent's identity file mid-flight. A spawn-keyed
  filename does not have this problem — each spawn gets its own file.
- The file's contents are the attested agent name/identity string —
  whatever value you want `internal/attestation` to return as the
  `Identity.Subject` for that spawn, and whatever you list under
  `roles.<name>.entitled_identities` to entitle it.

Write this file once, at spawn start, before the spawn runs anything that
might mint. Nothing later in the spawn's lifetime should need to touch it
again.

### 2. Spawn-scoped identity env — set once, not per command

The sidecar file alone is not enough — the sidecar provider also needs to
know *which* identity file belongs to *this* invocation. It does that by
reading an identity env var (the `session_id_env` field of the matching
`attestation.sidecars` entry, e.g. `<IDENTITY_ENV>`) and using its value as
the `<spawn_id>` suffix to look up.

**The requirement, stated precisely:** at spawn start, export `<IDENTITY_ENV>`
once into the whole subagent process's environment — not into any single
command's environment, and not re-injected per tool call. Because child
processes inherit their parent's environment by default, every subprocess
and every command the spawn ever runs — a push, a review comment, a merge,
or any future verb you haven't written yet — inherits the same env var
automatically and resolves the same attested identity, with zero
per-command wiring.

**The failure mode this avoids:** it is tempting to instead inject the
identity var only into the specific commands you know mint something today
(for example, just the push command). This looks like it works, because
those specific commands succeed. But you cannot enumerate every command
that will ever mint over the life of a harness — new verbs get added, and
each one you didn't explicitly wire silently falls through the resolver to
the next layer instead of erroring: refused as an unresolvable identity by
default, or, under `allow_os_user: true` (see "The built-in fallback" above),
answered by the OS-user fallback. The mint then either succeeds as the wrong
identity, or fails with an error that looks like a permissions bug rather than
what it actually is: a missing identity var on that one command. Debugging this after the fact, command by command, is exactly the
trap spawn-scoped env avoids — set the var once, for the whole spawn, and
there is no command left to forget.

### 3. Multiple sidecar namespaces in one deployment

A single deployment commonly needs to attest more than one kind of caller
at once — for example, short-lived per-spawn subagents (section 1-2 above)
*and* a longer-lived session process, such as an interactive lead agent
that mints directly without going through a per-spawn harness. Both need
their own namespace: a different `<dir>`/`<file_prefix>` pair, keyed on a
different id (a per-spawn id for one, a per-session id for the other).

`attestation.sidecars` is a list for exactly this reason — configure one
entry per namespace. Entries are tried in the order listed, and the first
entry whose identity file is present for the current invocation wins:

```yaml
attestation:
  sidecars:
    # Per-spawn namespace — checked first. Short-lived subagents, keyed on
    # a per-spawn id so concurrent spawns never collide.
    - dir: <dir>
      file_prefix: <file_prefix>
      session_id_env: <IDENTITY_ENV>
    # Session namespace — checked second. A long-lived lead/interactive
    # agent, keyed on a per-session id.
    - dir: <dir>
      file_prefix: <file_prefix>
      session_id_env: <IDENTITY_ENV>
```

Put the per-spawn entry first if both files could plausibly be present in
the same invocation — a spawned subagent's identity should win over an
inherited session identity it happens to also see in its environment.
Every field in every entry is still required together per entry (see
"Configuring your own attestation source" above); an entry with any field
missing is disabled, not partially applied.

### 4. Structured sidecar records (`identity_field`) — lr-f1bfe8

Each `attestation.sidecars` entry may optionally set `identity_field`
instead of writing a bare identity string to the sidecar file:

```yaml
attestation:
  sidecars:
    - dir: <dir>
      file_prefix: <file_prefix>
      session_id_env: <IDENTITY_ENV>
      identity_field: attested_name   # optional, per-entry
```

- **Unset** (the default): unchanged whole-file behavior — the file's
  entire contents, trimmed of whitespace, are `Identity.Subject`.
- **Set**: the sidecar file is parsed as a structured object (JSON or
  YAML) and the named field's value becomes `Identity.Subject`. The
  remaining recognized fields — `parent_session_id`, `spawn_id`,
  `agent_type`, `spawned_at` — are captured onto the resolved `Identity`
  whenever present, for cross-attribution/audit (which parent session
  spawned which unit of work). None of the four attribution fields is
  required; their absence never fails the read. Only `identity_field`
  itself is required once you opt in.

This lets a harness write ONE sidecar file per spawn instead of splitting a
bare identity file and a separate structured metadata file.

**Fail-closed on a malformed structured record.** If the file is present
but does not satisfy the structured-sidecar contract — not parseable as
JSON or YAML, `identity_field` absent from the parsed object, or the named
field present but empty or not a string — resolution returns a hard,
named-field error. This is deliberately distinct from the file simply not
existing (which stays the normal `ErrNoIdentity` miss, per section 3 of
`docs/SIDECAR-READ-CONTRACT.md`): a structured sidecar that IS present but
broken is a configuration or harness bug, not an absent attester, and must
never be silently treated as "this layer declines."

### 5. Domain-aware fail-closed MISS — lr-2ca216

This section documents a **resolution-policy** distinction, not a config
setting: which MISS behavior applies depends on the trust boundary the
resolved identity is used for, not on anything in `config.yaml`.

- **Local mint domain** (GitHub App installation tokens, today's only mint
  path): unchanged. A per-spawn sidecar MISS falls through to the next
  configured provider — typically the session sidecar — exactly as
  described in "Multiple sidecar namespaces" above. This is intentional: a
  long-lived lead/interactive session legitimately has no per-spawn sidecar
  of its own and must resolve via its session sidecar (lr-86779f).

- **A2A / remote-facing mint domain**: a per-spawn sidecar MISS must
  **never** fall through to the session sidecar. The token in this domain
  crosses a trust boundary to a remote peer; a wrong-identity mint here is
  a confused-deputy privilege-attribution failure, not a local
  over-grant — the peer would authorize the parent lead's (higher-trust)
  role for a spawn that never earned it, with nothing at the boundary able
  to detect the substitution.

`internal/attestation.DomainResolver` (`domain_policy.go`) implements this
as a policy layered on top of the same shared provider chain every mint
domain uses — it does not reorder or duplicate that chain. `DomainA2A`
requires a per-spawn-scoped resolver to succeed; a MISS there is a
definite refusal (`ErrPerSpawnRequired`), never a softened fallback.

A third domain, `DomainLocalSubagent` (lr-2a8653), applies the identical
PerSpawn-required policy to the *local* GitHub-domain mint (the one
`gatekeeper mint` performs today) when the invocation is itself a spawned
subagent expecting its own per-spawn sidecar — closing the confused-deputy
gap where a subagent's per-spawn MISS silently fell through to the session
sidecar and minted its PARENT session's identity. `DomainLocal` remains the
default for an invocation with no per-spawn source by design (a
lead/director session, lr-86779f); it is unaffected.

**Status in this repository:** `gatekeeper mint` (`cmd/gatekeeper/main.go`)
constructs a `DomainResolver` for every invocation. It selects
`DomainLocalSubagent` when the configured per-spawn sidecar namespace's own
`session_id_env` is set in the process environment (a per-spawn harness is
active for this invocation) and `DomainLocal` otherwise. `gatekeeper
mint-a2a` consumes `DomainA2A` for the A2A/remote-facing mint path — see "A2A
token flow" below for the full walkthrough.

## The A2A caller-attestation contract (required fields)

What a structured sidecar record must carry so gatekeeper can resolve an A2A
caller's attestation with no deployment-specific knowledge in gatekeeper
source is specified by section 4 above ("Structured sidecar records"; only
the field named by `identity_field` is required, the attribution fields are
optional) and by [`docs/SIDECAR-READ-CONTRACT.md`](SIDECAR-READ-CONTRACT.md)
section 8. For an A2A mint the identity MUST resolve from the per-spawn
sidecar entry (section 5 above). A producer implements that by writing a file
that satisfies it; this repository never needs code that knows the
producer's identity.

The contract for what an A2A *peer* validates is the Identity Assertion
contract, [`docs/identity-contract.md`](identity-contract.md) (section 9),
which supersedes the former `docs/A2A-ATTESTATION-CONTRACT.md`.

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
end-to-end walkthrough: sidecar attestation -> gatekeeper's policy decision
(PDP) -> OpenBao issuance -> the wire JWT -> peer validation.

### The mechanism (B3 — attest-and-route, not mint-on-behalf-of)

An earlier design considered having gatekeeper mint directly through its own
OpenBao credential on behalf of an arbitrary attested caller. That does not
work: OpenBao rejects a template-supplied `sub` override on an
`identity/oidc/role` (a reserved key) and always stamps the *authenticated*
entity's own id. The mechanism gatekeeper actually implements is different,
and is *stronger*, not a workaround:

1. **Sidecar attestation** (layer 1 above) resolves the caller's identity
   from a structured sidecar record (section 4 above). For `mint-a2a` specifically, this MUST resolve through the
   **per-spawn** sidecar entry: `attestation.DomainA2A`'s fail-closed MISS
   policy (section 5, above) means a per-spawn miss refuses outright and
   never falls through to a session-scoped identity.
2. **Gatekeeper PDP**: `internal/a2apolicy.Policy.Check(identity, audience)`
   resolves the attested identity's A2A caller role and verifies that role
   covers the requested audience (`a2a_mapping` in `config.yaml`, documented
   above). An identity absent from the mapping, or a role that does not
   cover the requested audience, refuses here — **before any OpenBao call
   at all**.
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
requested audience, parent session id) lives. `gatekeeper mint-a2a` writes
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

Requires a per-spawn sidecar attestation (see "The mechanism" above) and a
covering `a2a_mapping` entry for the resolved identity/audience pair.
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
`/run/clagentic-gatekeeper/identity.sock`. `hooks-install` takes
an optional `--allow-rewritten` setting (off by default): a rewritten Bash call
then carries `permissionDecision: allow` and no export-prefix allow rule is
added. It is meant only for sessions that run under the runtime's sandbox, where
the sandbox and the deny rules are the bound; see `docs/RUNTIME-HOOKS.md`
("Allow with the rewrite"). It also takes a repeatable `--deliver-command <glob>`
(off by default): with any given, only a Bash call that is exactly one simple
command matching a glob is rewritten and every other call is left alone; see
`docs/RUNTIME-HOOKS.md` ("Deliver only listed commands"). The commands a hook or a registration
runs (`hook`, `hooks-install`) have no built-in default: they need `--socket` or
a `--config` that sets `identity.socket_path`. A socket path from any of these
must be absolute and at most 107 bytes (the unix socket path limit); a relative
or longer one is refused, naming the flag or the key. The same absolute-path
rule applies to every other path the config names: `identity.key_path`,
`jwks_path`, `definitions_dir`, `spawn_root`, `attestation.sidecars[].dir` (and
the legacy `attestation.sidecar.dir`), and `attestation.configured.source` when
its `type` is `file`.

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
inside the `RuntimeDirectory` (see "Installing and updating the unit"). The hook also handles a missing directory: a missing session
directory is answered with one new session assertion (the same definition), and
a stale child record is dropped and the child issued again, at most one session
re-issue per hook event, so live sessions recover on their next call.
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
byte for byte unchanged and the output names the migration and why.

Before any write, each file the run replaces is copied into the backup directory
and `manifest.json` records every path, its backup (or `created`) and the sha256
before and after. The output ends with the backup directory and the revert
command. A write that fails after an earlier one restores what the run wrote and
reloads before it exits non-zero. Without systemctl the unit step prints one line
and is skipped with exit 0; the config step still runs when a config is named.

`gatekeeper serve-revert --manifest <path> [--force]` restores every replaced
file from the manifest, removes every file the run created and runs one
`daemon-reload`, without a restart. It refuses, writing nothing and exiting
non-zero, when a target's current sha256 is not the manifest's after-hash (the
file was edited since the run) unless `--force` is given.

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
  covers `attestation.sidecars[].dir`, `attestation.sidecar.dir`,
  `attestation.configured.source` (type `file`), and the socket flags of
  `serve`, `issue-session`, `issue-child`, `hook`, `hooks-install` and
  `self-check`;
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
(`attestation.sidecars[1].dirr`). The walk follows the YAML the decoder reads,
so a key that arrives through a merge key (`<<`) or an anchor is checked where
it lands, and `<<` itself is never reported. The names of the entries under
`roles` and `a2a_mapping` are yours to choose; the keys inside each entry are
checked. `roles.<name>.permissions` is free-form. A top-level key that only
holds an anchor the document then uses is a place to define it, not a setting,
and is not reported. The removed `identity.operator_*` keys keep their own
warning and are not reported twice. A config with no unknown key writes
nothing, so a caller that requires an empty stderr from `mint` is unaffected.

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
   to. The edited document must load too, and `min_grade` must be a known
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
| `requested_permissions` | the permissions gatekeeper asked GitHub for |
| `outcome` | `ok` or `error` |
| `failure_category` | on error only, see below |
| `status` | the HTTP status GitHub answered with |
| `request_id` | GitHub's `X-GitHub-Request-Id`, the handle GitHub support looks a call up by |
| `permissions` | on success, the permissions GitHub actually granted |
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
| 1. Attested identity | Who is asking | `attestation.configured` / `attestation.sidecars` in `config.yaml` | Yes — a broken configured/sidecar provider is a hard error, not a silent fallthrough |
| 2. Role entitlement | What that identity may mint | `roles.<name>.entitled_identities` in `config.yaml` | Yes — empty/absent list refuses to mint (see [`docs/ROLES.md`](ROLES.md)) |
| 3. Credential grantor | What credentials the role gets | Secret broker (`broker.*` in `config.yaml`) | N/A — reached only after 1 and 2 pass |
| 2a. A2A caller entitlement (`a2a_mapping`, lr-0ae541) | Which A2A role and peer audience(s) an A2A caller identity may request | `a2a_mapping` in `config.yaml` (`internal/a2apolicy`) | Yes — absent/empty mapping refuses every request; additive, off by default, no effect on layer 2 above |
| 3a. A2A issuance (`a2a_provider`, lr-890fae) | OpenBao B3 issuance surface `gatekeeper mint-a2a` brokers through once 2a permits | `a2a_provider` in `config.yaml` (`internal/a2atoken` / `internal/a2amint`) | Yes — unconfigured/partial stanza refuses with a config error; reached only after 1 and 2a pass; additive, off by default, no effect on `gatekeeper mint` |

If you set up nothing beyond the defaults, layer 1 has no identity source (the
built-in OS-user fallback is off unless `attestation.allow_os_user: true`) and
layer 2 is fully closed (no role has default entitlements). Both are
deliberate: a bare install cannot mint anything until you configure a real
identity source and real entitlements — and if you configure real
attestation, a misconfiguration there will tell you loudly rather than
quietly degrading to the fallback.
