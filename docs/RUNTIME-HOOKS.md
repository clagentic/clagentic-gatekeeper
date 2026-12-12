# Runtime adapters and the runtime binding

The issuer (`gatekeeper serve`) hands an assertion to a process. This page
describes who that process is, and the client commands that deliver the
assertion into a runtime: `hook claude-code`, `hook process`, `hooks-install`
and `render-agent`.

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
or for an interpreter its script), not from the hook.

### Which process is the requester

The issuer knows its own client: `serve` records the path of the `gatekeeper`
binary it runs from. A peer whose executable is that file is a **client
process** (a hook, or the `issue-session` / `issue-child` CLI) and is bound to
the runtime above it. Any other peer is a direct client of the socket and is its
own runtime, as before.

The comparison is by device and inode, resolved on each request, so replacing
the binary in place (a rename, as a package upgrade does) does not strand hooks
started from the new file.

### The ancestry rule

For a client process:

1. Start at the peer's parent (the ppid `/proc` reports for the `SO_PEERCRED`
   pid).
2. If that parent is a shell running a command string (`sh -c ...`, `bash -lc
   ...`: an executable named sh, bash, dash, ash, zsh, ksh, mksh or busybox with
   a leading short option cluster containing `c`), it is a wrapper the runtime
   used to start the hook. Climb to its parent. At most three wrappers are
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
identity. Hooks of one runtime therefore agree, a hook under a different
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
non-zero and prints nothing on stdout. Unlike the event hooks the adapter is not
fail-open: the launcher decides what a child with no identity may do, and a
launcher keyed on the exit code is unaffected by the signal line.

The adapter prints a line; it does not own the child's environment. A launcher
that applies the `CLAGENTIC_IDENTITY_DIR` line MUST remove an inherited
`CLAGENTIC_IDENTITY_UNAVAILABLE` from the child environment (contract section
6.1), and sets the signal only when it applies no directory line.

## Claude Code hooks

```
gatekeeper hook claude-code <event> --socket <path> --state-dir <dir> [--mode warn|enforce]
```

The hook JSON arrives on stdin. The socket and state directory are always
explicit: there is no default socket (`--config` with `identity.socket_path` is
accepted in place of `--socket`).

| Event | Action |
|-------|--------|
| `session-start` | `issue-session`. The definition is the payload's `agent_type` when the session runs under a harness agent; `--origin` comes from configuration. Records the delivery directory. Prints nothing (stdout of this event becomes model context). |
| `subagent-start` | `issue-child` with the payload's `agent_type` and `agent_id`, parented on the session assertion. Prints nothing. |
| `pre-tool-use-bash` | In enforce mode prefixes exactly one statement, `export CLAGENTIC_IDENTITY_DIR=<dir>; `, to the original command for the current `agent_id`, or for the session when the payload has none (see "Calls without an agent_id"). The original text follows byte for byte. No shell wrapper, no other variable, and `TMPDIR` is never touched. A command that already starts with the statement is left alone, and so is a command that provably cannot use the identity (see "Read-only commands are not rewritten"). If the agent has no directory yet (its start event never arrived), the first Bash call issues the child. In enforce mode the log names, with event, session id and agent id, a child issued for a call that found no record (`child-issued`) and a record replaced because its directory was gone (`child-reissued`); an ordinary delivery adds no line. |
| `subagent-stop` | Removes nothing. The agent's record and delivery directory are left to expiry: the issuer's reaper removes the directory by age and the session-start prune removes the record with its session's state, as a session's own are. A stopped agent can be resumed with the same `agent_id`, and a command it started may still be running, so a later call by that agent is delivered the same directory until its assertion expires (an expired record is not renewed). In enforce mode the log gets one line naming the event, session id, agent id and decision (`agent-stopped`, or `no-record`). |
| `user-prompt-submit` | When `--refresh-below` is set and the session assertion has less than that left, asks for a new session under the same definition and records the new directory. The old directory is left for the issuer's reaper because a running command may still use it. |

### Calls without an agent_id

The rule, for a Bash call:

- **A payload with an `agent_id` is a subagent's.** It gets its own child
  identity, never the session's, whatever its `agent_type`.
- **A payload without an `agent_id` is the session's own call.** It gets the
  session identity, whether or not subagents are running, unless it names an
  `agent_type` that is not the one the session's `SessionStart` payload carried
  (compared as received, so a session that started without an `agent_type`
  matches only a call without one). Such a call gets no rewrite and the decision
  `agentless-type-mismatch` is logged.

No state about live subagents is consulted for a call without an `agent_id`, so
a child record expiring, or a session refresh writing a new session record,
cannot change what the session is given.

#### Capture provenance

The rule rests on real payloads captured on Claude Code 2.1.316 (`claude -p`,
throwaway project settings, one hook script recording the verbatim payload of
`SessionStart`, `SubagentStart`, `SubagentStop` and `PreToolUse` for Bash).
Sanitized captures are committed under `internal/hook/testdata/claude-2.1.316/`,
one file per shape, and each has a test: session id, agent ids, paths, agent
names, tool use ids, command text and message text are placeholders; key sets,
member presence, the literal `fork` type and the other values are as captured.

| Fixture | Shape |
|---------|-------|
| `lead-no-agent` | session without an agent definition: no `agent_type` on `SessionStart` or `PreToolUse` |
| `lead-agent` | session under `--agent`: `agent_type` on both, equal |
| `lead-agent-child-live`, `lead-no-agent-child-live` | the session's calls while a background subagent is live |
| `named-child` | a named subagent: `agent_id` and its own `agent_type` on `SubagentStart` and `PreToolUse` |
| `same-type-child` | a subagent of the same `agent_type` as the session |
| `fork-child` | a forked subagent: `agent_type` is `fork`, with its own `agent_id` |

In every captured shape, every subagent call carried an `agent_id` and no call
of the session did. The session's `agent_type`, when present, equalled the one on
its `SessionStart`. A same-type subagent shows that `agent_type` alone cannot
separate a subagent from the session. Every payload, a subagent's included,
carries the session's `session_id`. An earlier run of the same method with nested and
several concurrent subagents showed each carrying its own `agent_id`. With `CLAUDE_CODE_FORK_SUBAGENT=0`
the runtime refuses the fork spawn (`Agent type 'fork' not found`) and no
subagent hook fires.

#### Forked subagents

A fork child reaches the normal `agent_id` path with `agent_type` `fork`. The
issuer treats `fork` as any other agent definition name: the child is issued
its own `fork`-typed identity (role ceiling: the definition's roles, narrowed to
what the session holds) when a definition named `fork` exists in the issuer's
definitions directory, and is refused `definition_unknown` when none does. In
that case the hook logs the refusal and delivers nothing to the fork child. In
neither case does the fork child receive the session identity.

#### Logging

In enforce mode every call that gets no identity because of the identity path is
written to `<state-dir>/hook.log`: an issue failure, `dir-unusable` and
`undeliverable` with their causes, and the cause-less decisions
`agentless-type-mismatch`, `expired` and `no-session` as
`no identity delivered: <decision>`. A call that is not rewritten because the
command cannot use an identity, already carries one, or is not Bash is not an
identity refusal and is not logged. In warn mode the decision of every event
goes to the capture file instead.

#### Residual

A subagent of the same `agent_type` as the session that lost its `agent_id`
cannot be told from the session's own call and would receive the session
identity. It was never observed on 2.1.316; hook implementations elsewhere document a payload of
that shape (`agent_type` present, `agent_id` absent) as a historical class. The
`agentless-type-mismatch` refusal covers that shape only where the subagent's
type differs from the session's. The rule uses only the hook's own state, so it
holds on the chained path (`--compose`) too.

### No new permission prompts

By default the hook never returns a `permissionDecision`. A rewritten call is
`updatedInput` alone; every other event, and every Bash call that is not
rewritten (no session, a non-Bash tool, expired assertion, warn mode), exits 0
with empty output. The runtime's own permission flow decides every call. The one
exception is the opt-in setting described under "Allow with the rewrite
(sandboxed sessions only)" below.

Delivery relies on **one permissions allow rule**:

```
Bash(export CLAGENTIC_IDENTITY_DIR=*)
```

The harness evaluates the rewritten command part by part (the coordinator
probe), so the leading `export` statement is matched against that rule and the
original command is checked against the operator's rules exactly as it would
have been without the hook. `hooks-install` writes the rule into the settings
`permissions.allow` list next to the hook registration. It adds it once, never
duplicates it and never edits another rule; `--remove` deletes the hooks and
that rule and nothing else. **A registrar that does not use `hooks-install` must
add the rule itself**; without it a rewritten call prompts. The prompt and
no-prompt behaviour is proven in the live run, not by the unit tests.

**The rule does not make the prefix transparent in a sandboxed session.** Observed
on Claude Code 2.1.322 with the runtime's sandbox on: a rewritten command still
prompts with the rule present. The runtime checks the command part by part, and
its sandbox auto-allow does not apply to the compound the prefix creates. A
deployment that runs sessions under the sandbox uses the setting below instead.

### Allow with the rewrite (sandboxed sessions only)

`--allow-rewritten` is a setting, **off by default**. With it on, a rewritten
Bash call carries `permissionDecision: "allow"` next to `updatedInput`, so the
rewrite raises no prompt because of how the identity was delivered, and no
export-prefix allow rule is needed.

- Where it applies: only a call this hook rewrites in enforce mode. Every
  no-rewrite path (warn mode, a read-only command, an already-delivered command,
  no session, an expired or unusable assertion, a non-Bash tool, any error or
  missed deadline) emits exactly what it emits with the setting off.
- Composed (`--compose`): an upstream allow is kept as it was; an upstream that
  gave no decision gets `allow` together with the statement; an upstream deny,
  ask, defer or stop, a non-zero exit and every fallback pass through byte for
  byte. Gatekeeper never turns a deny or ask into an allow.
- Turn it on: `hooks-install ... --allow-rewritten` (the flag is written into the
  `pre-tool-use-bash` command; a registrar that does not use `hooks-install`
  adds `--allow-rewritten` to that command itself and needs no export-prefix
  rule). Turn it off: re-run `hooks-install` without the flag (the entry is
  rewritten in place and the export-prefix rule is added again) or run
  `--remove`.
- Meant only for sessions that run under the runtime's sandbox. A hook allow
  skips the runtime's own permission prompt and also its built-in path check for
  reads. Outside a sandbox that removes the only bound. Inside one, the bound is
  the sandbox: writes are limited to the sandbox write roots, and reads of
  sensitive paths must be closed by the sandbox filesystem `denyRead` setting
  and by `Read` deny rules (a `denyRead` binds Bash reads; the `Read` tool needs
  its own deny rule). Native `permissions.deny` rules still win over the hook
  allow. The hook does not detect whether a sandbox is on and refuses nothing;
  turning the setting on is the builder's decision for the sessions it is
  registered in.

### Exempt commands (`--exempt-command`)

`--exempt-command <glob>` is a setting, **off by default** (no glob), and may be
given more than once. A Bash call whose whole text is one simple command matching
a glob is left alone: no rewrite, no `permissionDecision`, no issuer call, empty
output (composed, the upstream's reply unchanged, nothing added). Warn mode
records the decision `exempt-command` and rewrites nothing, as it always does.

- Why: a runtime may match its sandbox exclusion list against the command the
  hook returns, not the one it was given. Measured on Claude Code 2.1.335: a call
  with a hook allow or a rewrite is matched on its `updatedInput`, so any shell
  prefix, the delivery statement included, keeps an excluded command from
  matching, while an unrewritten command matches. Registering the same command
  prefix here and in the sandbox exclusion list lets that command run outside
  the sandbox.
- Glob form: literal words separated by single spaces, then optionally one
  trailing ` *` (`<word> <word> *`), or an exact command with no `*`. A command
  matches when it equals the literal words or starts with them and a space. Any
  other shape (a `*` anywhere else, other glob characters, an empty entry, a
  leading or trailing space, a control character) is refused: `hooks-install`
  exits non-zero naming the entry and writes nothing, and the hook exits 1 (never
  the blocking 2).
- Only a single simple command is exempt. A compound (`;`, `&&`, `||`, `|`, `&`,
  a newline), a command substitution, a backtick, a subshell, any redirection or
  anything the shell grammar the hook reads cannot parse is not exempt and keeps
  the delivery. A runtime keeps a compound sandboxed as a whole whatever its
  first word is.
- An exempt command runs with **no delivered identity**: a program that needs
  the identity from the environment does not get it from this hook.
- It is independent of `--allow-rewritten` and `--compose`, and adds no refusal
  and no permission rule. The runtime's own permission flow decides an exempt
  command, as it would without the hook.
- Turn it on: `hooks-install ... --exempt-command '<glob>'` (one flag per glob,
  written into the `pre-tool-use-bash` command). Turn it off: re-run
  `hooks-install` without the flag, or `--remove`.

#### Argument template (`--exempt-command-arg`)

`--exempt-command-arg '<glob> <template>'` is a second setting, **off by
default**, that pairs one `--exempt-command` glob with a template. For an exempt
call whose glob has a template, the hook appends one argument to the command: the
template with `{dir}` replaced by the call's own delivery directory, the one an
unexempt call would get in its `export` statement (the session's directory for the
session's own call, the spawned agent's own directory for that agent's call). The
call is otherwise untouched, and nothing goes in front of it.

- Why an argument and not a prefix: a runtime matches its sandbox exclusion
  against the command the hook returns. Measured on Claude Code 2.1.335, any
  shell prefix defeats the match and an argument appended after the excluded
  command keeps it. The call therefore still runs outside the sandbox and still
  carries its caller's identity, which a bare exempt call does not.
- The receiving program must accept that argument; the hook cannot know whether
  it does.
- The value is the glob, one space, then the template; the last space is the
  boundary (a template holds no space), so a glob with spaces is unambiguous.
  `--exempt-command-arg 'tool run * --dir={dir}'` pairs the glob `tool run *`
  with `--dir={dir}`.
- Template form: one shell word with exactly one `{dir}` and otherwise only
  `[A-Za-z0-9._=/-]`. The glob must be one of the `--exempt-command` globs, and a
  glob has at most one template. Anything else is refused: `hooks-install` exits
  non-zero naming the entry and writes nothing, and the hook exits 1.
- No append, and the call keeps the exempt outcome above, when the command
  already carries the argument (a word equal to the template's text before
  `{dir}`, or, when that text ends in `=`, equal to it without the `=` or
  starting with it), when it has a bare `--` word, or when the call has no usable
  identity (no session record, an expired one, an unusable directory).
- Under `--allow-rewritten` the appended call carries `permissionDecision allow`,
  as every rewrite does; without it the reply carries `updatedInput` alone.
  Composed, the upstream's reply is kept and the append merged as a rewrite is
  (an upstream ask or deny passes through). Warn mode records `would-append` and
  appends nothing; an enforce-mode append records `exempt-appended`.
- Turn it on: `hooks-install ... --exempt-command '<glob>' --exempt-command-arg
  '<glob> <template>'`. Turn it off: re-run `hooks-install` without the flag, or
  `--remove`.

### Deliver only listed commands (`--deliver-command`)

`--deliver-command <glob>` is a setting, **off by default** (no glob), and may be
given more than once. With none, every call is rewritten as described above. With
at least one, a Bash call is rewritten with the delivery statement only when its
whole text is one simple command matching a glob; every other call is left alone:
no rewrite, no `permissionDecision`, no issuer call, empty output (composed, the
upstream's reply unchanged, nothing added). Warn mode records the decision
`not-listed` for such a call and `would-deliver` for a listed one, and rewrites
nothing.

- Why: the rewrite puts `export CLAGENTIC_IDENTITY_DIR=...;` in front of the
  command, which makes it a compound command. A runtime's own read-only or mode
  auto-approval does not cover a compound command, and a permission prompt for
  the rewritten call leads with the export. A call that needs no identity should
  keep its own approval path; listing only the commands that read the delivered
  directory leaves every other call unchanged.
- Which commands to list is the installing builder's choice: the hook names no
  program and treats none specially.
- Glob form and refusals: the same as `--exempt-command`. A malformed entry makes
  `hooks-install` exit non-zero naming the entry and write nothing, and the hook
  exit 1 (never the blocking 2).
- Only a single simple command is listed. A compound, a command substitution, a
  backtick, a subshell, any redirection or anything the shell grammar the hook
  reads cannot parse is not listed and is left unrewritten.
- Order of checks: an `--exempt-command` match is decided first, exactly as
  without this setting (including its `--exempt-command-arg` append); a command
  that already sets `CLAGENTIC_IDENTITY_DIR` is left as it is; then the deliver
  list; a listed command that the read-only rule covers is still left alone.
- It is independent of `--compose`. With `--allow-rewritten` off, the one allow
  rule `hooks-install` adds, `Bash(export CLAGENTIC_IDENTITY_DIR=*)`, is what
  clears the export part of a listed call; with it on, a listed call carries
  `permissionDecision allow`. An unlisted call carries neither.
- Turn it on: `hooks-install ... --deliver-command '<glob>'` (one flag per glob,
  written into the `pre-tool-use-bash` command). Turn it off: re-run
  `hooks-install` without the flag, or `--remove`.

### Read-only commands are not rewritten

The leading `export` statement makes every command it is put in front of a
compound command. On Claude Code the runtime's own read-only approval (`date`,
`ls`, `cat` and similar run with no rule) does not apply to a compound command,
so a rewritten `date` prompts unless an operator rule covers it. Rather than
write allow rules for a command set (a permission-behaviour change on every
registered host), the hook leaves such a command alone: the outcome is exactly
that of the other no-rewrite paths (empty output, exit 0, no decision; composed,
the upstream's bytes unchanged), so the runtime's own flow decides as it would
without gatekeeper.

The rule is closed, not a list of commands that look harmless. A command is left
alone only when all of these hold; any doubt rewrites it (fail toward delivery):

- it is one or more simple commands joined by `;`, `&&`, `||` or `|`;
- each simple command's first word is, unquoted and by bare name, one of
  `cat`, `date`, `echo`, `grep`, `head`, `ls`, `pwd`, `tail`, `wc`. These only
  read files and print; none has an option that executes another program or
  writes a file, so none can run a minting tool or hand it the environment.
  `date` takes only display options and `+format` operands (never one that sets
  the clock);
- no word expands anything: no `$` or backquote outside single quotes (no
  variable, no command substitution), no `(` `)` (no subshell, no process
  substitution), no backslash, no unquoted `*` `?` `[`, no comment, newline or
  control character, no background `&`;
- no redirection except the exact words `2>/dev/null`, `>/dev/null` and `2>&1`;
- no word contains `/proc` or `environ`, the file path by which a reader could
  still see a delivered variable.

`printenv` is deliberately not in the set: the variable lives in the
environment, so printing it is a use of the identity. `env`, `find`, `xargs`,
`sh`, `sort`, `sed`, `awk`, `tee`, `git`, `make` and every other program run
the rewrite. A command such as `date; gatekeeper mint ...` or
`echo $(gatekeeper mint ...)` is a mixed command and is rewritten.

The decision is made on the command that will run: composed, that is the
upstream's rewritten command when it gave one. The set trusts that the names
resolve to the system utilities; a shell function or alias that shadows one of
them is outside what a hook can see.

The live run proves both sides (`docs/LIVE-TEST.md`): the common read-only
commands in an enforce session with only the registration's own rule do not
prompt, and a mixed command is still delivered the directory.

The wildcard rule does not admit runtime-determined values (coordinator probe):
a model-written `export CLAGENTIC_IDENTITY_DIR=` whose value contains a command
substitution, in the `$(...)` or backquote form, was denied by the harness before
execution even with the rule present. The rule therefore covers the issued
literal path and not a value a command computes.

The value of `CLAGENTIC_IDENTITY_DIR` must be a plain absolute path of letters,
digits and `._/+-`. A directory path that carries anything else is not
delivered (the refusal is logged and the command runs unchanged), so the one
statement the rule admits can never carry shell syntax.

When another hook is composed with `--compose`, the other hook's `allow`, `deny`
or `ask` passes through exactly as it gave it. Gatekeeper adds no decision and
prefixes the statement only when the other hook allowed or made no decision. The
hook never wraps the command in `sh -c` or `bash -c`.

### Failure behaviour

A failed, erroring or slow hook never blocks a tool call and never hangs a
session start. Every error is appended to `<state-dir>/hook.log` (ids and causes
only, never a token or payload value) and the hook exits 0 with no output, so
the command runs without the export. Each call to the issuer is bounded by
`--timeout` (default 3s; a value that is not positive means the default), and
gatekeeper's whole part of a hook runs under one deadline of that plus 2s, after
which the hook answers with what it already has. The registration gives the
runtime a 5s timeout.

Consumers must fail closed on an absent or invalid `CLAGENTIC_IDENTITY_DIR`; the
hook's delivery is best effort by design. A launcher that deliberately delivers
nothing may say why with the optional `CLAGENTIC_IDENTITY_UNAVAILABLE` signal
of the identity contract (section 6.1); `gatekeeper hook process` prints it (see
the process adapter). The Claude Code event hooks never set it: they are
fail-open and best effort, and the one statement the pre-tool-use rewrite adds
is the `export CLAGENTIC_IDENTITY_DIR=<dir>; ` the allow rule admits. With the
directory set the signal is ignored (contract section 7).

### Warn mode first

A registration ships in `warn` mode (the default of `hooks-install`): hooks
issue, record and log, but rewrite nothing, and each event appends one line to
`<state-dir>/shapes.jsonl`: the event name, which payload members arrived and of
which JSON type (never a value), the decision, and the hook process's ancestry
(pid, ppid, comm, executable name and option flags, never an argument value).
That file is how the real payload shapes and the real hook process tree are
captured before `--mode enforce` is registered.

### Coexisting with another Bash-rewriting hook

Runtime hooks that match the same tool run in parallel, and when several return
`updatedInput` the last to finish wins, nondeterministically. Two registered
Bash rewriters therefore drop each other's output. A deployment that already
registers one (for example a per-spawn environment stamp) registers this hook
**instead of** it, with `--compose <absolute path>`: the other hook is run first
on the same payload, and this hook prefixes its one statement to whatever command
that hook produced.

- the other hook exits non-zero: its stdout, stderr and exit code pass through
  and nothing is added, so a deny stays a deny;
- it cannot be run, or exceeds its budget: nothing is emitted and the call
  proceeds unchanged;
- it denies, asks, defers or stops the run: its reply passes through byte for
  byte;
- it allows or makes no decision: the statement goes in front of its command (or
  the payload's), and the rest of its reply, its permission decision included, is
  kept; no decision is added where it gave none, unless `--allow-rewritten` is
  on, which adds `allow` there.

In warn mode the composed hook's reply is returned unchanged.

The rule is one invariant: in compose mode the upstream's result (stdout, stderr
and exit code) is the process result, unless gatekeeper's own bounded part adds
the statement to an upstream allow or no-decision. Every other path yields the
upstream's bytes and exit code exactly: a flag that does not parse, an unknown
event or mode, a state directory that is missing or relative, an issuer that
cannot be reached, an oversized or unparseable payload, a tool that is not
`Bash`, a panic, a missed deadline, a reply that cannot be written (the exit
code is still the upstream's). Details:

- The upstream runs **first**, on the raw stdin, before any size cap, payload
  parse or tool-name check. `hooks-install` writes it at a fixed position
  directly after the event (`pre-tool-use-bash --compose <path>
  --upstream-timeout <duration> ...`), where it is found before any other flag is
  parsed. A hand-written registration that puts `--compose` elsewhere gets the
  upstream only if the whole command line parses.
- `--upstream-timeout` that is not a positive duration means the registered
  default (5s), never an expired deadline.
- An upstream that exited has given its verdict, whatever its exit code and even
  when the exit lands on its deadline. Only a process still running at the
  deadline, which is killed, has no verdict; the hook then emits nothing, as a
  failed hook does, and never an allow.
- Gatekeeper's own part runs after the upstream under one deadline (the issuer
  call timeout plus 2s) and falls back to the upstream's bytes.
- Gatekeeper writes nothing of its own to stderr while composing; its reasons go
  to the hook log.
- The composed entry's runtime timeout is the upstream's budget plus 8s.
  `hooks-install` sets it. **A hand-written registration must set the longer
  limit too** (the upstream's own timeout plus 8s), or the runtime may cut the
  hook off before the upstream's verdict is emitted.
- Known difference from the upstream registered alone: the output of the
  upstream is read until it exits plus a 250ms window for pipes a background
  descendant keeps open, where the runtime would wait for those pipes to close.

### Registration

```
gatekeeper hooks-install --runtime claude-code --settings <path> --socket <path> \
    [--state-dir <dir>] [--mode warn|enforce] [--origin <o>] [--refresh-below 30m] \
    [--compose <path>] [--allow-rewritten] [--exempt-command <glob>]... \
    [--exempt-command-arg '<glob> <template>']... [--deliver-command <glob>]... \
    [--binary <path>] [--dry-run]
gatekeeper hooks-install --runtime claude-code --settings <path> --remove
```

Registers `SessionStart`, `UserPromptSubmit`, `SubagentStart`, `SubagentStop`
and `PreToolUse` (matcher `Bash`), each in a group of its own so removal edits
nothing it did not create. It is idempotent: a second run with the same options
does not touch the file; a changed option (the mode, say) updates the adapter's
own entries in place; duplicates collapse to one. Foreign hooks and settings are
never edited. The settings file is parsed and rewritten as JSON, so object keys
come out sorted and formatting is normalized on the first write.

It also adds the one allow rule `Bash(export CLAGENTIC_IDENTITY_DIR=*)` to
`permissions.allow` (see "No new permission prompts"), except with
`--allow-rewritten`, which adds no rule and leaves one already present as it is
(see "Allow with the rewrite").

`--remove` is the rollback: it deletes exactly the adapter's entries, the groups
that held only them, and that one allow rule (an allow list or permissions
object that removing the rule leaves empty goes with it). A permissions object
that holds no such rule is never touched.

### Limitations

- The codex adapter is not part of this release. A runtime without a
  per-command hook cannot refresh or scope the variable per command; the
  process adapter is the supported shape for it (one session per launched
  process, fixed for its life).
- A hook command must run `gatekeeper` directly (as `hooks-install` writes it).
  A hook that runs a wrapper script makes the script's shell the runtime.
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
