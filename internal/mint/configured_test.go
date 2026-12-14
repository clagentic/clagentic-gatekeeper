package mint_test

import (
	"context"
	"strings"
	"testing"

	"github.com/clagentic/clagentic-gatekeeper/internal/attestation"
	"github.com/clagentic/clagentic-gatekeeper/internal/githubapp"
	"github.com/clagentic/clagentic-gatekeeper/internal/mint"
	"github.com/clagentic/clagentic-gatekeeper/internal/mintrecord"
	"github.com/clagentic/clagentic-gatekeeper/internal/roles"
)

func TestConfiguredIdentityGates(t *testing.T) {
	cases := []struct {
		name       string
		instance   string
		minGrade   string
		entitled   []string
		wantErr    []string // substrings; nil means permitted
		wantFailed string   // record failure category on refusal
	}{
		{name: "entitled default grade", instance: "inst-1", entitled: []string{"agent-x"}},
		{name: "entitled harness grade", entitled: []string{"agent-x"}, minGrade: "harness"},
		{name: "workload min grade refused", minGrade: "workload", entitled: []string{"agent-x"},
			wantErr: []string{"workload", "harness", "grade"}, wantFailed: mintrecord.CategoryEntitlement},
		{name: "not entitled refused", entitled: []string{"someone-else"},
			wantErr: []string{"agent-x", "not entitled"}, wantFailed: mintrecord.CategoryEntitlement},
		{name: "no entitled list refused", wantErr: []string{"not entitled"}, wantFailed: mintrecord.CategoryEntitlement},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := attestation.Identity{
				Subject: "agent-x", Source: attestation.SourceConfigured, Grade: attestation.GradeHarness,
				InstanceID: tc.instance, SessionID: "sess-1",
			}
			b := builderBinding()
			b.EntitledIdentities = tc.entitled
			b.MinGrade = tc.minGrade
			var events []mint.AuditEvent
			var recs []mintrecord.Record
			minted := false
			svc := &mint.Service{
				Roles: roles.NewRegistry(),
				Broker: &fakeBroker{vals: map[string]string{
					testAppIDPath: testAppID, testInstallIDPath: testInstallID,
					testPrivateKeyPath: testFakeKey, testAppSlugPath: testAppSlug,
				}},
				AttestationResolver: attestation.NewResolver(assertionProvider{id}),
				Bindings:            map[string]mint.RoleBinding{"builder": b},
				Audit:               func(ev mint.AuditEvent) { events = append(events, ev) },
				Record:              func(r mintrecord.Record) { recs = append(recs, r) },
				MintFunc: func(context.Context, githubapp.MintRequest) (githubapp.Token, error) {
					minted = true
					return fakeToken, nil
				},
			}

			_, err := svc.Mint(context.Background(), "builder", nil)
			if len(events) != 1 || events[0].Source != "configured" || events[0].Grade != "harness" ||
				events[0].InstanceID != tc.instance || events[0].SessionID != "sess-1" || events[0].Permitted != (tc.wantErr == nil) {
				t.Errorf("audit events = %+v", events)
			}
			if len(recs) != 1 || recs[0].Caller == nil || recs[0].Caller.AgentID != tc.instance || recs[0].Caller.SessionID != "sess-1" {
				t.Fatalf("records = %+v", recs)
			}
			if tc.wantErr == nil {
				if err != nil || !minted {
					t.Fatalf("err = %v, minted = %v, want a permitted mint", err, minted)
				}
				return
			}
			if err == nil || minted {
				t.Fatalf("err = %v, minted = %v, want a refusal", err, minted)
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
			if recs[0].FailureCategory != tc.wantFailed {
				t.Errorf("failure category = %q, want %q", recs[0].FailureCategory, tc.wantFailed)
			}
		})
	}
}
