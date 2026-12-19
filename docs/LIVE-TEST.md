# Live test: the real caller shapes against an isolated issuer

`make live-test` builds the current tree, starts a private issuer, and runs the
shapes in which the issuer and `gatekeeper mint` are actually called: real
processes over the real socket, with the kernel's `SO_PEERCRED` and `/proc`
deciding who the caller is. Unit tests cannot cover that, and a change to
anything that decides or refuses at runtime (the binding, the process adapter,
the mint providers) is only proven by a run like this.

It is self-contained. It needs no operator, no shared service and no installed
gatekeeper, so a merge gate can run it as a pre-check on its own.

## Run it

```
make live-test
make live-test LIVETEST_ARGS="--shape mint-caller/"
```

The make target runs `go run ./cmd/livetest`. The command is a separate program
rather than a `gatekeeper` subcommand so that test-only code is not part of the
shipped binary; it drives the binary as an external process, which is also what
the runtime binding needs (the harness and the binary under test must be
different executables).

Requirements: a Go toolchain (the tree is built) and linux. On any other
platform it reports one skip and exits 0.

| Flag | Meaning |
|------|---------|
| `--source <dir>` | Module root to build. Default `.`. |
| `--binary <path>` | Test this prebuilt binary and build nothing. |
| `--temp-dir <dir>` | Where the private directory is created. Default: the system temporary directory. The socket path inside it must stay under 108 bytes. |
| `--shape <prefix>` | Run only the shapes whose name starts with the prefix; repeatable. Setup and teardown still run. Shapes that do not match are neither run nor reported, and the summary counts only the shapes that ran. A prefix that matches no shape fails the run with a `shape-filter` line naming it, so a typo never passes as an empty green run. Without it every shape runs. |

## Output

One JSON object per line on stdout, as each shape finishes, then a summary:

```
{"shape":"issuer/session-direct-client","status":"pass"}
{"shape":"issuer/unknown-definition-refused","status":"pass"}
{"summary":{"fail":0,"pass":2,"skip":0}}
```

`status` is `pass`, `fail` or `skip`; `reason` explains a fail or a skip. The
exit status is 0 when nothing failed, 1 when any shape failed, and 130 when the
run was interrupted. Diagnostics go to stderr.

## What it does

1. Creates a private directory (mode 0700). Everything below lives in it.
2. Builds `./cmd/gatekeeper` into it (or adopts `--binary`).
3. Writes a signing key, created owner-only (0600) from its first byte, and three
   definitions with invented names (`example-lead`, `example-builder`,
   `example-ops`).
4. Starts `gatekeeper serve` on a socket in the directory, in its own process
   group.
5. Runs the shapes below.
6. Stops serve and everything started in its group, removes the directory, and
   reports a `teardown` result. This happens on success, on failure, and on
   `SIGINT`, `SIGTERM` or `SIGHUP`. `SIGKILL` cannot be intercepted by any
   process.

It touches nothing outside that directory except the Go toolchain's own build
cache.

## Shapes

Issuer, always run:

| Shape | What it proves |
|-------|----------------|
| `issuer/session-direct-client` | A process that connects to the socket itself is its own runtime; the assertion verifies and names it. |
| `issuer/assertion-verifies-against-published-keys` | The assertion verifies, with the standard library alone, against the key set both from the published file and from the socket; a changed payload, an unknown key and an empty key set are refused. |
| `issuer/session-cli-direct` | `issue-session` run directly is bound to the process above it, not to itself. |
| `issuer/session-cli-under-command-wrapper` | The same through a `sh -c` wrapper, as a runtime that starts clients through a shell would. |
| `issuer/child-under-command-wrapper-same-runtime` | `issue-child` under the same runtime succeeds and carries the child's claims. |
| `issuer/child-under-different-runtime-refused` | `issue-child` under a different runtime is refused as `parent_pid_mismatch`. |
| `issuer/unknown-definition-refused` | An unknown definition is refused as `definition_unknown`. |
| `adapter-process/child-holds-assertion` | The process adapter's assignment, placed in a child's environment, gives that child a valid assertion with no per-command step. |
| `self-check/fresh-against-isolated-serve` | `gatekeeper self-check` against the isolated serve and its published key set file reports the socket reachable and the key set fresh, and exits 0. |
| `self-check/stale-after-one-byte-of-jwks-changes` | The same check against a copy of the published file with one byte changed reports `stale` and exits non-zero. |
| `issuer/rotation-old-kid-verifies-unknown-kid-refused` | On a serve of its own: a token is issued, serve is restarted with a new current key and the previous key as an inline retired public JWK, and the old token still verifies before its `exp` against the key set both from the published file and from the socket, as does a token under the new key. The same token with an unknown `kid` is refused. |

The rotation shape starts its own serve, so the run's shared issuer and its key
are never restarted.

Mint, always run. These run the real `gatekeeper mint` as a separate process,
resolving identity from an assertion this run's issuer issued and delivered
through the process adapter. Only the git host's token endpoint is stubbed, by a
server inside the harness; credentials come from the environment broker:

| Shape | What it proves |
|-------|----------------|
| `mint/assertion-delivered-direct` | A delivered builder assertion mints builder; `--json` carries the identity and stderr carries the audit line naming subject and grade. |
| `mint/assertion-delivered-under-command-wrapper` | The same through a `sh -c` wrapper. |
| `mint/driven-origin-assertion-verified-by-mint` | An assertion issued for origin `driven` is delivered through the process adapter and verified by mint. |
| `mint/human-origin-session-refused-by-process-adapter` | The process adapter refuses origin `human` before any request is made. |
| `mint/role-outside-assertion-refused` | The same assertion asked for another role is refused, naming both roles, and nothing is printed. |
| `mint/no-assertion-configured-provider-harness-grade` | With no assertion configured, the configured env source and `entitled_identities` mint; `--json` carries the identity (source configured, grade harness) and stderr carries the audit line. |
| `mint/tampered-assertion-refused` | A delivered assertion whose payload no longer matches its signature is refused. |

Mint callers, always run. One shape per way a consumer invokes `gatekeeper mint`
(its exact argv, role, identity source and broker), each in both configurations,
named `mint-caller/<form>/<configuration>`:

- `no-assertion`: no assertion provider configured. The identity is a session
  sidecar the caller inherits. The output must be exactly what it was before the
  assertion provider existed: the bare token and a newline (or, with `--json`,
  exactly `token`, `expires_at` and `app_slug`), and an empty stderr.
- `assertion`: the assertion provider configured and an assertion delivered
  through the process adapter, for the definition that carries the role. The
  bare output is unchanged; `--json` adds `identity`; stderr carries the audit
  line naming subject and grade.

| Form | What it is |
|------|------------|
| `token-helper-<name>` | A configured token helper: the session environment inherited, no repository forwarded. The roles are builder, reviewer, merger and reader; one form passes `--json`; one passes no `--config`, so the working directory's `config.yaml` is read; `token-helper-health-probe` asks for a role the config does not know and must be refused before any identity or credential is touched. |
| `direct-exec-<role>` | A script that executes the binary with `--repo` and `--config` and the secret-store login (`BROKER_ROLE_ID`, `BROKER_SECRET_ID`) in its environment, for builder, reviewer, merger, security and reader. The broker is the OpenBao broker against a stand-in inside the harness that checks the login, so the real login and read path runs; the token request must be scoped to the repository. |
| `configured-env-source` | A harness that sets the configured subject, instance and session variables in the mint process's own environment (named `mint-caller/configured-env-source`, with no configuration suffix). Four cases: permitted, with the identity (source configured, grade harness, both ids) in `--json` and on the audit line; a role with `min_grade: workload` refused naming the grade; a subject no role entitles refused; and the sidecar session variable also set, where the configured identity is still the one used. Refusals read no credential. |
| `daemon-no-identity-os-user-default` | A daemon that passes no identity at all, with no `allow_os_user` key. Nothing can answer, since the OS-user provider is off by default: the mint is refused as an unresolvable identity, nothing is printed, and no credential is read. |
| `daemon-no-identity-os-user-explicit-false` | The same with `allow_os_user: false`: refused identically. |
| `daemon-no-identity-os-user-explicit-true` | The same with `allow_os_user: true`: the OS-user provider answers, the mint succeeds, stderr carries the deprecation warning, and no assertion audit line is written. |

Only the git host's token endpoint (and the stand-in secret store) is not real;
the identity, entitlement, grade and refusal decisions all run in the real
binary. The key the App JWT is signed with is generated per run.

The harness no longer drives an agent runtime: the Claude Code hook adapter it
exercised was removed (see "Migrating off the Claude Code hook adapter" in
`docs/SETUP.md`), and identity for such a session is the `configured-env-source`
shape above.

## Running it from a merge gate

Configure the gate's pre-check to run the command and read its exit status:

```
make live-test
```

The run creates and removes its own private directory and starts nothing that
outlives it, so it needs no operator acknowledgement of its own. A step that does
touch live shared state (the installed binary, user-level settings, a real git
host) is not part of it and still needs one.

A command runner that bounds one command's duration, or that admits no
whitespace inside an argument, runs one shape at a time with `--shape`, which
takes a name prefix and is repeatable. From the checkout:

```
go -C <checkout> run ./cmd/livetest --shape mint-caller/configured-env-source
```

What the run cannot cover, because it needs real credentials or live shared
state: a mint against a real git host with a real App key, a real secret store,
the installed binary and its user-level config, and any service already running
on the host. Those steps are the only ones that need an operator.

The per-shape record from a normal test run, which is also a gate:

```
go test ./internal/livetest -run RunOnThisHost -live -v
```

`-live-shape <prefix>` (repeatable) is `--shape`, and a prefix that matches no
shape fails. Without `-live` the test skips.
