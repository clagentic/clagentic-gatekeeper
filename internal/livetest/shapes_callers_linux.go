//go:build linux

package livetest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// This file holds one mint shape per caller of `gatekeeper mint` found by
// searching the consumers, run with the assertion provider configured and an
// assertion delivered, plus the shapes for a caller that identifies itself
// through attestation.configured and for one that passes no identity at all. A
// form is the caller's own argv (role, repository, config and output flags),
// its identity source and its broker. Names are the forms' own; the caller each
// stands for is listed in docs/LIVE-TEST.md.

const callerRepo = "example/example-repo"

// deprecatedConfigLinePrefix starts the stderr line mint prints when it falls
// back to the working directory's config.yaml.
const deprecatedConfigLinePrefix = "gatekeeper: deprecated: using ./config.yaml"

// callerForm is the way one caller invokes mint.
type callerForm struct {
	id   string
	role string
	// repo is passed as --repo when set.
	repo string
	// json is passed as --json.
	json bool
	// noConfig leaves out --config, so the config is the working directory's.
	noConfig bool
	broker   brokerKind
	// refused marks a form whose role the config does not know: mint must refuse
	// it before it resolves an identity or reads a credential.
	refused bool
}

func (f callerForm) argv(cfgPath string) []string {
	args := []string{"mint", "--role", f.role}
	if f.repo != "" {
		args = append(args, "--repo", f.repo)
	}
	if !f.noConfig {
		args = append(args, "--config", cfgPath)
	}
	if f.json {
		args = append(args, "--json")
	}
	return args
}

// definitionFor is the invented definition whose assertion carries role.
func definitionFor(role string) string {
	switch role {
	case "reviewer":
		return defLead
	case "merger", "security", "reader":
		return defOps
	}
	return defBuilder
}

func callerForms() []callerForm {
	return []callerForm{
		// A configured token helper: the session environment is inherited and no
		// repository is forwarded.
		{id: "token-helper-push", role: "builder"},
		{id: "token-helper-push-structured", role: "builder", json: true},
		{id: "token-helper-review", role: "reviewer"},
		{id: "token-helper-merge", role: "merger"},
		{id: "token-helper-close-pr", role: "merger"},
		{id: "token-helper-post-merge", role: "merger"},
		{id: "token-helper-git-host-api", role: "reader", noConfig: true},
		{id: "token-helper-acquire", role: "reader"},
		{id: "token-helper-health-probe", role: "example-probe", refused: true},
		// A script that executes the binary itself with the repository and the
		// secret store's login in its environment.
		{id: "direct-exec-builder", role: "builder", repo: callerRepo, broker: brokerOpenBao},
		{id: "direct-exec-reviewer", role: "reviewer", repo: callerRepo, broker: brokerOpenBao},
		{id: "direct-exec-merger", role: "merger", repo: callerRepo, broker: brokerOpenBao},
		{id: "direct-exec-security", role: "security", repo: callerRepo, broker: brokerOpenBao},
		{id: "direct-exec-reader", role: "reader", repo: callerRepo, broker: brokerOpenBao},
		{id: "direct-exec-security-pr-reader", role: "security", repo: callerRepo, broker: brokerOpenBao},
	}
}

func (e *Env) callerShapes() []shape {
	var out []shape
	for _, f := range callerForms() {
		out = append(out, shape{name: "mint-caller/" + f.id + "/" + configName(true), run: e.shapeCaller(f)})
	}
	out = append(out, shape{name: "mint-caller/configured-env-source", run: e.shapeConfiguredEnv})
	// A daemon that passes no identity at all: nothing can answer, so the mint
	// is refused, never answered with the OS user.
	for _, assertion := range []bool{false, true} {
		out = append(out, shape{name: "mint-caller/daemon-no-identity/" + configName(assertion), run: e.shapeNoIdentity(assertion)})
	}
	return out
}

func configName(assertion bool) string {
	if assertion {
		return "assertion"
	}
	return "no-assertion"
}

func (e *Env) shapeCaller(f callerForm) func(context.Context) error {
	return func(ctx context.Context) error {
		fx, err := e.newCallerFixture(fixtureSpec{assertion: true, broker: f.broker, cwdConfig: f.noConfig})
		if err != nil {
			return err
		}
		defer fx.close()
		def := definitionFor(f.role)
		assignment, err := e.assertionAssignmentFor(ctx, def)
		if err != nil {
			return err
		}
		env := append(append([]string{}, fx.env...), assignment)
		res, err := e.gk(ctx, runOpts{Env: env, Dir: fx.cwd}, f.argv(fx.cfgPath)...)
		if err != nil {
			return err
		}
		if f.refused {
			return checkRefused(res, fx, "")
		}
		if err := checkMinted(f, res, def); err != nil {
			return err
		}
		return checkScope(f, fx)
	}
}

// checkRefused requires a refusal that printed no token and reached for no
// credential. wantStderr, when set, must appear in the reason.
func checkRefused(res procResult, fx *callerFixture, wantStderr string) error {
	if res.Code == 0 || res.Stdout != "" {
		return fmt.Errorf("a refused mint was not refused (exit %d, stdout %.100q)", res.Code, res.Stdout)
	}
	if res.Stderr == "" || !strings.Contains(res.Stderr, wantStderr) {
		return fmt.Errorf("refused without the expected reason %q: %.300s", wantStderr, res.Stderr)
	}
	if n := len(fx.stub.exchangeBodies()); n != 0 || fx.stub.loginCount() != 0 || fx.stub.readCount() != 0 {
		return fmt.Errorf("a refused mint still reached the credential store or the git host (%d exchanges, %d logins, %d reads)", n, fx.stub.loginCount(), fx.stub.readCount())
	}
	return nil
}

// checkMinted checks a successful mint's stdout and stderr: the bare token by
// default, the identity in --json, and the audit line on stderr.
func checkMinted(f callerForm, res procResult, def string) error {
	if res.Code != 0 {
		return fmt.Errorf("mint exit %d: %.300s", res.Code, res.Stderr)
	}
	if !f.json {
		// The default output is the bare token and nothing else: a consumer that
		// reads one line never sees the identity.
		if res.Stdout != mintToken+"\n" {
			return fmt.Errorf("stdout is %.100q, want the bare token and a newline", res.Stdout)
		}
	} else {
		var raw map[string]any
		if err := json.Unmarshal([]byte(res.Stdout), &raw); err != nil {
			return fmt.Errorf("mint did not print JSON: %w", err)
		}
		if raw["token"] != mintToken || raw["app_slug"] != "example-app" {
			return fmt.Errorf("output members %v", raw)
		}
		if exp, _ := raw["expires_at"].(string); exp == "" {
			return fmt.Errorf("no expires_at in %v", raw)
		}
		id, _ := raw["identity"].(map[string]any)
		if id["subject"] != "agent:"+def || id["source"] != "assertion" || id["grade"] != "workload" {
			return fmt.Errorf("identity %v", raw["identity"])
		}
	}
	// A caller that passes no --config reads the working directory's file, and
	// is told so before anything else is printed.
	if f.noConfig && !strings.HasPrefix(res.Stderr, deprecatedConfigLinePrefix) {
		return fmt.Errorf("a caller with no --config saw no deprecation line on stderr: %.300s", res.Stderr)
	}
	for _, want := range []string{"mint audit:", "permitted=true", `grade="workload"`, "agent:" + def} {
		if !strings.Contains(res.Stderr, want) {
			return fmt.Errorf("the audit line lacks %q: %.300s", want, res.Stderr)
		}
	}
	return nil
}

// checkScope requires the token request to name the repository exactly when the
// caller passed one.
func checkScope(f callerForm, fx *callerFixture) error {
	bodies := fx.stub.exchangeBodies()
	if len(bodies) != 1 {
		return fmt.Errorf("%d token requests reached the git host, want 1", len(bodies))
	}
	scoped := strings.Contains(bodies[0], `"repositories":["example-repo"]`)
	if (f.repo != "") != scoped {
		return fmt.Errorf("token request %.200s does not match --repo %q", bodies[0], f.repo)
	}
	if f.broker == brokerOpenBao && fx.stub.loginCount() == 0 {
		return fmt.Errorf("the secret store login was never made")
	}
	return nil
}

// shapeConfiguredEnv is a caller whose harness sets the configured subject,
// instance and session variables in the mint child's own environment. Each case
// is a deployment and an environment; wantErr empty means the mint must succeed
// with the configured identity, otherwise it must be refused with that reason
// before any credential is read.
func (e *Env) shapeConfiguredEnv(ctx context.Context) error {
	ids := []string{configuredVarInstance + "=inst-1", configuredVarSession + "=sess-1"}
	cases := []struct {
		name    string
		spec    fixtureSpec
		subject string
		wantErr string
		// extraEnv is set in the mint child's environment besides the configured
		// variables.
		extraEnv []string
	}{
		{name: "permitted", spec: fixtureSpec{configured: true}, subject: configuredSubject},
		{name: "below min_grade", spec: fixtureSpec{configured: true, minGrade: "workload"}, subject: configuredSubject, wantErr: "workload"},
		{name: "not entitled", spec: fixtureSpec{configured: true}, subject: "example-other-caller", wantErr: "example-other-caller"},
		// A variable a former harness set to say the caller is a subagent. Nothing
		// reads it any more, so the configured identity is still the one used.
		{name: "former subagent session variable set", spec: fixtureSpec{configured: true}, subject: configuredSubject, extraEnv: []string{formerSubagentSessionVar + "=s1"}},
	}
	for _, c := range cases {
		fx, err := e.newCallerFixture(c.spec)
		if err != nil {
			return err
		}
		env := append(append([]string{}, fx.env...), configuredVarSubject+"="+c.subject)
		env = append(append(env, ids...), c.extraEnv...)
		res, err := e.gk(ctx, runOpts{Env: env}, "mint", "--role", "builder", "--config", fx.cfgPath, "--json")
		if err != nil {
			fx.close()
			return err
		}
		err = checkConfiguredCase(res, fx, c.subject, c.wantErr)
		fx.close()
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
	}
	return nil
}

func checkConfiguredCase(res procResult, fx *callerFixture, subject, wantErr string) error {
	if wantErr != "" {
		return checkRefused(res, fx, wantErr)
	}
	if res.Code != 0 {
		return fmt.Errorf("mint exit %d: %.300s", res.Code, res.Stderr)
	}
	var out mintOutput
	if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
		return fmt.Errorf("mint did not print JSON: %w", err)
	}
	id := out.Identity
	if out.Token != mintToken || id == nil || id.Subject != subject || id.Source != "configured" || id.Grade != "harness" || id.AgentID != "inst-1" || id.SessionID != "sess-1" {
		return fmt.Errorf("token %q identity %+v", out.Token, id)
	}
	for _, want := range []string{"mint audit:", `source="configured"`, `grade="harness"`, `agent_id="inst-1"`, `session_id="sess-1"`, "permitted=true"} {
		if !strings.Contains(res.Stderr, want) {
			return fmt.Errorf("the audit line lacks %q: %.300s", want, res.Stderr)
		}
	}
	return nil
}

// shapeNoIdentity is a caller that passes no identity: no assertion delivered,
// nothing in the environment but the broker. Nothing can answer, so the mint is
// refused as an unresolvable identity, nothing is printed and no credential is
// read: the OS user the daemon runs as is never offered.
func (e *Env) shapeNoIdentity(assertion bool) func(context.Context) error {
	return func(ctx context.Context) error {
		// The secret store broker makes the refusal's "no credential read" claim
		// observable; the environment broker would not.
		fx, err := e.newCallerFixture(fixtureSpec{assertion: assertion, broker: brokerOpenBao})
		if err != nil {
			return err
		}
		defer fx.close()
		res, err := e.gk(ctx, runOpts{Env: fx.env}, "mint", "--role", "builder", "--config", fx.cfgPath)
		if err != nil {
			return err
		}
		return checkRefused(res, fx, "resolve attested identity")
	}
}

// runtimeMintShapes run mint inside a subagent of a real agent runtime, in the
// foreground and the background: the identity comes from the delivery the hook
// made for that agent.
func (e *Env) runtimeMintShapes() []shape {
	var out []shape
	for _, background := range []bool{false, true} {
		kind := map[bool]string{false: "foreground", true: "background"}[background]
		name := runtimePrefix + "claude-code/" + kind + "-subagent-mint/" + configName(true)
		out = append(out, shape{name: name, run: e.runtimeMintShape(name, background)})
	}
	return out
}

func (e *Env) runtimeMintShape(name string, background bool) func(context.Context) error {
	return func(ctx context.Context) error {
		if _, err := e.runtimeSetup(ctx); err != nil {
			return err
		}
		// The file broker keeps the credentials out of the runtime's environment.
		fx, err := e.newCallerFixture(fixtureSpec{assertion: true, broker: brokerFile})
		if err != nil {
			return err
		}
		defer fx.close()
		command := e.Bin + " mint --role builder --config " + fx.cfgPath
		step := "Wait for it in the foreground."
		if background {
			step = "Start it in the background (run_in_background true). Then run the command sleep 20, up to five times, until the subagent's result has arrived."
		}
		// The command is quoted so the sentence's own punctuation is never taken
		// for part of a path.
		prompt := driverPreamble + "Use the " + defBuilder + " subagent with this prompt: Run this exact command with the Bash tool, without the quotes, and reply with its output only: '" + command + "'. " + step + " Then reply with the word done."
		return e.runtimeShape(ctx, runtimeShape{
			name:   name,
			prompt: func(*Env) string { return prompt },
			check: func(_ *Env, r *runtimeRun) error {
				if !strings.Contains(r.stream, mintToken) {
					return retryable{fmt.Errorf("the subagent's mint result was not printed")}
				}
				if !strings.Contains(r.stream, "mint audit: subject=") || !strings.Contains(r.stream, "permitted=true") {
					return fmt.Errorf("the subagent minted, but not from its delivered assertion (no audit line)")
				}
				return nil
			},
		}, fx.env)
	}
}
