# Runtime adapters and the runtime binding

The issuer (`gatekeeper serve`) hands an assertion to a process. This page
describes who that process is, and the client commands that deliver the
assertion into a runtime: `hook process` and `render-agent`.

The Claude Code hook adapter (`hook claude-code`) and its registration command
(`hooks-install`) were removed. Identity for a Claude Code session now comes
from `attestation.configured` (type `env`), fed by a hook the deployment owns
that reads the harness payload; see "Migrating off the Claude Code hook adapter"
in `docs/SETUP.md`.

## The binding invariant

An assertion issued by `issue-session` or `issue-child` is bound to the
**runtime process that owns the session** (for Claude Code, the long-lived
Claude Code process). It is never bound to the transient process that made the
request, and never to anything the request says.

The binding is derived from the kernel's view of the requester: the
`SO_PEERCRED` pid, then the parent chain `/proc` reports, read from `/proc` and
bracketed by start time. A pid, start time and executable file identity triple
(device and inode of `/proc/<pid>/exe`) is recorded for the runtime and checked
again on every `issue-child`. A `/proc` read failure, or an ancestry that breaks
a rule below, refuses the request. Nothing falls back to binding the requester.

`rt.id` of an assertion comes from the bound runtime process (its executable,
or for an interpreter its script), not from the requesting client.

### Which process is the requester

The issuer knows its own client: `serve` records the path of the `gatekeeper`
binary it runs from. A peer whose executable is that file is a **client
process** (`hook process`, or the `issue-session` / `issue-child` CLI) and is
bound to the runtime above it. Any other peer is a direct client of the socket
and is its own runtime, as before.

The comparison is by device and inode, resolved on each request, so replacing
the binary in place (a rename, as a package upgrade does) does not strand
clients started from the new file.

### The ancestry rule

For a client process:

1. Start at the peer's parent (the ppid `/proc` reports for the `SO_PEERCRED`
   pid).
2. If that parent is a shell running a command string (`sh -c ...`, `bash -lc
   ...`: an executable named sh, bash, dash, ash, zsh, ksh, mksh or busybox with
   a leading short option cluster containing `c`), it is a wrapper the runtime
   used to start the client. Climb to its parent. At most three wrappers are
   climbed; more refuses.
3. The first ancestor that is not such a wrapper is the runtime.
4. A shell running a script file (`sh launcher.sh`), an interactive shell, and
   every non-shell are never skipped. A launcher written as a shell script is
   therefore the runtime for the clients it starts.

Conditions that refuse (`runtime_unbound`):

- the parent is pid 0 or 1 (an orphan or init: no runtime above);
- an ancestor runs as a different uid than the peer, or its uid cannot be read;
- an ancestor started after the process below it (a parent cannot);
- the chain is read twice, each process bracketed by start time and parent pid,
  and any difference between the two reads (a process replaced mid-walk);
- more than three command wrappers.

A `/proc` read failure anywhere in the walk refuses with `peer_unattested`.

### Why request content cannot steer it

The walk starts from the kernel-reported pid and follows only the ppid values
`/proc` reports. The request body is never consulted. A request can still carry
a runtime id, and it must equal the one derived from the bound runtime or the
request is refused (`runtime_mismatch`); it cannot select a different runtime.
There is no request field that names a pid, a process, or a binding.

The trust boundary is the one the issuer already has: the serving uid. A process
of the same uid can start a child of any process it can see, so the binding
attributes a session to a runtime process of that uid; it does not defend one
same-uid process against another. Grants never follow `/proc` data: roles,
grade and delivery directory ownership follow the `SO_PEERCRED` uid and the
definition, exactly as before.

### What a child must satisfy

`issue-child` recomputes the binding for the requester and requires that the
parent token's recorded runtime has the same pid, start time and executable
identity. Clients of one runtime therefore agree, a client under a different
runtime is refused (`parent_pid_mismatch`), and a runtime that restarted does
not inherit the sessions of the one it replaced.

### Process adapter

`gatekeeper hook process --socket <path> [--definition <name>]` is for a
launcher that starts a runtime as a subprocess. Run it before exec; it issues a
session and prints `CLAGENTIC_IDENTITY_DIR=<dir>` on stdout. The launcher puts
that in the child's environment and the child holds its assertion for its whole
life with no per-command step. The binding is to the launcher process (the
parent of the `hook process` invocation), so run it as a direct child of the
launcher, not through `sh -c` from a script that is itself a wrapper of
something else.

When the issuer path yields no assertion, it exits non-zero (1, never 2) and
prints exactly one line, `CLAGENTIC_IDENTITY_UNAVAILABLE=<code>`
(identity contract section 6.1), never together with the directory line; the
cause goes to stderr. The code is:

- `owner_unsupported`: the issuer refused with `peer_uid_refused` (it serves only
  the user it runs as).
- `issuer_unavailable`: every other case: the issuer is unreachable, it refused
  with any other code, it answered with something that is not a refusal body,
  or the issued directory is not deliverable.

A usage error (an unknown flag, `--origin human`, a `--definition` that is not a
plain name, no socket named) withholds nothing from the issuer path: it exits
non-zero and prints nothing on stdout. The adapter is not fail-open: the
launcher decides what a child with no identity may do, and a launcher keyed on
the exit code is unaffected by the signal line.

The adapter prints a line; it does not own the child's environment. A launcher
that applies the `CLAGENTIC_IDENTITY_DIR` line MUST remove an inherited
`CLAGENTIC_IDENTITY_UNAVAILABLE` from the child environment (contract section
6.1), and sets the signal only when it applies no directory line.

Consumers must fail closed on an absent or invalid `CLAGENTIC_IDENTITY_DIR`. A
launcher that deliberately delivers nothing may say why with the optional
`CLAGENTIC_IDENTITY_UNAVAILABLE` signal; with the directory set the signal is
ignored (contract section 7).

### Limitations

- The codex adapter is not part of this release. A runtime without a
  per-command hook cannot refresh or scope the variable per command; the
  process adapter is the supported shape for it (one session per launched
  process, fixed for its life).
- A client must run `gatekeeper` directly. A wrapper script makes the script's
  shell the runtime.
- Windows and macOS build the client commands; `serve` and the binding are
  linux-only. On Windows `render-agent` refuses to read a definition: a file
  cannot be opened there without following a final-component link.

## `render-agent`

```
gatekeeper render-agent --runtime claude-code [--definitions-dir <dir>] <definition>
```

Reads a canonical definition (a path, or a name with `--definitions-dir`) and
writes the Claude Code native agent: frontmatter with `name`, `description`,
`tools` (a list becomes one comma separated string) and `model`, then the body
unchanged. `roles` and `trust_boundary` are the issuer's members and are not
carried. The native format requires a description, so a definition without one is
refused.
