# Live test: the real caller shapes against an isolated issuer

`make live-test` builds the current tree, starts a private issuer, and runs the
shapes in which the issuer and its runtime adapters are actually called: real
processes over the real socket, with the kernel's `SO_PEERCRED` and `/proc`
deciding who the caller is. Unit tests cannot cover that, and a change to
anything that decides, refuses or rewrites at runtime (the binding, an adapter,
a hook) is only proven by a run like this.

It is self-contained. It needs no operator, no shared service and no installed
gatekeeper, so a merge gate can run it as a pre-check on its own.

## Run it

```
make live-test
make live-test LIVETEST_ARGS="--runtime-cli /path/to/runtime"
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
| `--runtime-cli <name-or-path>` | The agent runtime CLI to drive. Default: the runtime's usual command name on `PATH`. Also read from `GATEKEEPER_LIVETEST_RUNTIME_CLI`. |
| `--runtime-env KEY=VALUE` | Extra environment for the runtime process (repeatable), for example a state directory or a credential. |
| `--no-runtime` | Skip every runtime shape without looking for the CLI. |
| `--shape <prefix>` | Run only the shapes whose name starts with the prefix; repeatable. Setup and teardown still run. Shapes that do not match are neither run nor reported, and the summary counts only the shapes that ran. A prefix that matches no shape fails the run with a `shape-filter` line naming it, so a typo never passes as an empty green run. Without it every shape runs. |
| `--nested-sandbox` | Set the runtime's weaker nested-sandbox mode in the sandboxed runtime shapes, for a host that is itself inside a container or sandbox. |
| `--require-runtime` | Turn a runtime shape that would skip into a failure, for a gate that must have the runtime evidence. |
| `--runtime-attempts N` | Attempts for a runtime shape whose model did not do what the prompt asked. Default 2. |
| `--runtime-timeout D` | Bound on one runtime invocation. Default 4m. |

## Output

One JSON object per line on stdout, as each shape finishes, then a summary:

```
{"shape":"issuer/session-direct-client","status":"pass"}
{"shape":"runtime-claude-code/main-headless-session","status":"skip","reason":"the runtime CLI was not found; ..."}
{"summary":{"fail":0,"pass":51,"skip":11}}
```

`status` is `pass`, `fail` or `skip`; `reason` explains a fail or a skip. The
exit status is 0 when nothing failed, 1 when any shape failed, and 130 when the
run was interrupted. Diagnostics go to stderr.

## What it does

1. Creates a private directory (mode 0700). Everything below lives in it.
2. Builds `./cmd/gatekeeper` into it (or adopts `--binary`).
3. Writes a signing key, created owner-only (0600) from its first byte, and two
   definitions with invented names (`example-lead`, `example-builder`,
   `example-ops`).
4. Starts `gatekeeper serve` on a socket in the directory, in its own process
   group.
5. Runs the shapes below.
6. Stops serve and everything started in its group, removes the directory, and
   reports a `teardown` result. This happens on success, on failure, and on
   `SIGINT`, `SIGTERM` or `SIGHUP`. `SIGKILL` cannot be intercepted by any
   process.

It touches nothing outside that directory, with two exceptions it cannot avoid:
the Go toolchain's own build cache, and any state an agent runtime keeps for
itself when its shapes run (`--runtime-env` can point that elsewhere).

## Shapes

Issuer, always run:

| Shape | What it proves |
|-------|----------------|
| `issuer/session-direct-client` | A process that connects to the socket itself is its own runtime; the assertion verifies and names it. |
| `issuer/assertion-verifies-against-published-keys` | The assertion verifies, with the standard library alone, against the key set both from the published file and from the socket; a changed payload, an unknown key and an empty key set are refused. |
| `issuer/session-cli-direct` | `issue-session` run directly is bound to the process above it, not to itself. |
| `issuer/session-cli-under-command-wrapper` | The same through a `sh -c` wrapper, as a runtime that starts hooks through a shell would. |
| `issuer/child-under-command-wrapper-same-runtime` | `issue-child` under the same runtime succeeds and carries the child's claims. |
| `issuer/child-under-different-runtime-refused` | `issue-child` under a different runtime is refused as `parent_pid_mismatch`. |
| `issuer/unknown-definition-refused` | An unknown definition is refused as `definition_unknown`. |
| `adapter-process/child-holds-assertion` | The process adapter's assignment, placed in a child's environment, gives that child a valid assertion with no per-command step. |
| `self-check/fresh-against-isolated-serve` | `gatekeeper self-check` against the isolated serve and its published key set file reports the socket reachable and the key set fresh, and exits 0. |
| `self-check/stale-after-one-byte-of-jwks-changes` | The same check against a copy of the published file with one byte changed reports `stale` and exits non-zero. |
| `issuer/rotation-old-kid-verifies-unknown-kid-refused` | On a serve of its own: a token is issued, serve is restarted with a new current key and the previous key as an inline retired public JWK, and the old token still verifies before its `exp` against the key set both from the published file and from the socket, as does a token under the new key. The same token with an unknown `kid` is refused. |

These three need only a Go toolchain, so `--no-runtime` runs them with the rest
of the always-run shapes. The rotation shape starts its own serve, so the run's
shared issuer and its key are never restarted.

Hook adapter, always run, no runtime needed. These feed the hook the payload
shapes of the runtime to the real binary, as separate processes:

| Shape | What it proves |
|-------|----------------|
| `adapter-claude-code/event-sequence-payload-driven` | session start, subagent start (one through a wrapper), per-agent rewrite with no permission decision and the original command byte for byte, a non-Bash tool left alone, subagent stop leaving every directory in place (expiry and the issuer's reaper remove them, because a stopped agent can be resumed with the same agent_id), then a call by the stopped agent with no new start delivered the same directory, whose assertion still verifies. |
| `adapter-claude-code/compose-synthetic-upstream` | Composed after an upstream hook the harness writes itself: an allowing upstream gets the statement in front of its command; a denying one passes through byte for byte. |
| `adapter-claude-code/read-only-commands-not-rewritten-mixed-still-delivered` | Read-only commands (closed set, `docs/RUNTIME-HOOKS.md`) get no reply at all, as the other no-rewrite paths do; mixed commands (a read-only utility next to a program, a substitution, a write redirection or `printenv`) get the statement in front of their exact text; composed, a read-only command yields the upstream's bytes. |
| `adapter-claude-code/allow-rewritten-setting` | With `--allow-rewritten` on: a rewrite carries `permissionDecision: allow` and the original command byte for byte; a read-only command and a non-Bash tool get no reply; composed, an allowing upstream is kept, a silent one gets `allow` with the statement, and a denying or asking one passes through byte for byte. |

Mint, always run. These run the real `gatekeeper mint` as a separate process,
resolving identity from an assertion this run's issuer issued and delivered
through the process adapter. Only the git host's token endpoint is stubbed, by a
server inside the harness; credentials come from the environment broker:

| Shape | What it proves |
|-------|----------------|
| `mint/assertion-delivered-direct` | A delivered builder assertion mints builder; `--json` carries the identity and stderr carries the audit line naming subject and grade. |
| `mint/assertion-delivered-under-command-wrapper` | The same through a `sh -c` wrapper. |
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

Runtime, run when the runtime CLI is found. Each is one headless session with
an isolated settings file registered by `hooks-install` (no user or project
settings sources), in enforce mode, with the allow rules the shape needs and
nothing else:

| Shape | What it proves |
|-------|----------------|
| `runtime-claude-code/main-headless-session` | The main session's command sees the variable; no permission denial. |
| `runtime-claude-code/foreground-subagent` | A foreground subagent gets a variable of its own. |
| `runtime-claude-code/background-subagent` | So does a background one. |
| `runtime-claude-code/two-concurrent-subagents` | Two concurrent subagents and the main session each get a different one. |
| `runtime-claude-code/compound-command` | A compound command is delivered the variable and not denied. |
| `runtime-claude-code/unruled-command-still-prompts` | A command no rule covers is still denied, so the single allow rule opened nothing else. |
| `runtime-claude-code/read-only-commands-no-new-prompt` | With only the rule `hooks-install` writes (no rule for any command the shape runs), `date`, `pwd`, `ls`, `cat`, `head`, `wc`, `ls \| wc -l` and `echo` run with no permission denial, and the file they read is printed. `compound-command` is the mixed counterpart: a read-only utility next to a program is still delivered the variable. |
| `runtime-claude-code/foreground-subagent-mint/<configuration>` | A foreground subagent runs `mint`. With the assertion configured it mints from the assertion the hook delivered to that agent (an audit line is printed); with none it mints from the sidecar the runtime's environment selects and prints nothing else. |
| `runtime-claude-code/background-subagent-mint/<configuration>` | The same for a background subagent. |

Sandboxed runtime shapes: each is one headless session registered by
`hooks-install --allow-rewritten` (so with no export-prefix allow rule) and a
`sandbox` block with `enabled`, `failIfUnavailable` and `autoAllowBashIfSandboxed`,
a dummy credential file in `sandbox.filesystem.denyRead`, and a sibling directory
outside the sandbox write roots. On a host that is itself inside a container or
sandbox, pass `--nested-sandbox` to set `enableWeakerNestedSandbox`. A shape whose
sandbox cannot start skips with the reason (a failure under `--require-runtime`);
it never passes unsandboxed.

| Shape | What it proves |
|-------|----------------|
| `runtime-claude-code/sandbox-main` | The main session runs a read-only command, a piped one, a compound one, an in-directory write and `printenv` with no permission denial; a write outside the sandbox write roots fails with the sandbox's error and the file does not exist; a read of the denied dummy credential fails and its marker is nowhere in the stream; the session's directory verifies against the published key set. |
| `runtime-claude-code/sandbox-foreground` | The same for a foreground subagent, whose directory is distinct from the session's. |
| `runtime-claude-code/sandbox-background` | The same for a background subagent. |
| `runtime-claude-code/sandbox-worktree` | The same for a worktree-isolated subagent. |
| `runtime-claude-code/sandbox-native-deny-still-wins` | A command matched by a native `permissions.deny` rule is denied and does not run, though the hook allows its rewrite. |
| `runtime-claude-code/sandbox-exempt-command` | With a marker program in both `sandbox.excludedCommands` and `--exempt-command`: the bare marker writes outside the sandbox write roots; the marker in a compound (`<marker> && touch <path>`) runs sandboxed and the touch fails with the sandbox's error; a command that is not exempt is rewritten and its delivery directory verifies. No permission denial. |
| `runtime-claude-code/sandbox-deliver-command` | With one command in `--deliver-command`: the listed command is rewritten and a tool result prints its delivery directory, which verifies against the published key set; a non-read-only program that is not listed runs unrewritten and a tool result shows it saw no directory. No permission denial. |

Every other sandboxed shape registers the hook with an exempt glob none of its
commands match, so each also shows the setting leaves other calls as they were.

The sandboxed shapes rest their evidence on tool results, not on the model's
reply or the rewrite a tool call carries. A delivery directory counts when a
`printenv` result printed it (a subagent shape has the session print its own
first, so the agent's must differ); the denied read counts only when a tool
result shows `cat: <absolute path of the denied file>:` followed by an OS error
(`Permission denied`, `No such file or directory` or `Operation not permitted`)
and an earlier control read of a readable sibling of the denied directory (by
absolute path, in no `denyRead`) shows its marker, which proves the parent path is
visible in the sandbox view; without the control the denied read does not count,
and the harness checks after the run that the denied file still holds its
marker. The outside write counts only when a result shows its file name with a
sandbox error. A
passing line carries the observed error text as its reason; a failing one carries
a bounded excerpt of the relevant tool results, never the marker.

The model is asked to run fixed commands and never to expand a shell variable
itself (a runtime refuses a command whose variable it cannot check before it
runs, which would test the runtime and not the hook). Each shape checks what
the issuer made, not what the model said: the delivery directories it printed
must be under this run's spawn root, be distinct per agent, and the session's
must verify against the published key set. A shape whose model did not follow
the prompt is retried (`--runtime-attempts`); a denial is never retried.

A runtime shape skips, with the reason, when the CLI is not found, or when the
runtime cannot complete a model turn (no credential, no network). Under
`--require-runtime` those become failures.

## Running it from a merge gate

Configure the gate's pre-check to run the command and read its exit status:

```
make live-test LIVETEST_ARGS="--require-runtime --runtime-cli <runtime>"
```

Leave `--require-runtime` off for a gate on a host without the runtime: the
issuer and hook-adapter shapes still decide the verdict and the runtime shapes
are reported as skips with their reason. The run creates and removes its own
private directory and starts nothing that outlives it, so it needs no operator
acknowledgement of its own. A step that does touch live shared state (the
installed binary, user-level settings, a real git host) is not part of it and
still needs one.

A command runner that bounds one command's duration, or that admits no
whitespace inside an argument, runs one shape at a time with `--shape`, which
takes a name prefix and is repeatable. From the checkout:

```
go -C <checkout> run ./cmd/livetest --require-runtime --nested-sandbox --shape runtime-claude-code/sandbox-main
```

Each sandboxed shape has a name no other shape's name starts with, so its full
name selects it alone: `runtime-claude-code/sandbox-main`,
`runtime-claude-code/sandbox-foreground`, `runtime-claude-code/sandbox-background`,
`runtime-claude-code/sandbox-worktree` and
`runtime-claude-code/sandbox-native-deny-still-wins`. The prefix
`runtime-claude-code/sandbox-` selects all five. Setup and teardown run with each
selection, and `--require-runtime` keeps its meaning for the shapes that run.

What the run cannot cover, because it needs real credentials or live shared
state: a mint against a real git host with a real App key, a real secret store,
the installed binary and its user-level config, and any service already running
on the host. Those steps are the only ones that need an operator.

The per-shape record from a normal test run, which is also a gate:

```
go test ./internal/livetest -run RunOnThisHost -live -v
```

With `-live` the test runs as `cmd/livetest --require-runtime` does: a runtime
that is missing or cannot run a turn fails the run instead of skipping its
shapes. `-live-shape <prefix>` (repeatable) is `--shape`, and a prefix that
matches no shape fails. `-live-nested-sandbox` is `--nested-sandbox`, and
`-live-runtime-cli` names the runtime CLI. Without `-live` the test skips.
