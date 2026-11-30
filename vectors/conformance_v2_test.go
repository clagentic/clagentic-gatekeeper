//go:build unix

package vectors

import (
	"reflect"
	"strings"
	"testing"
)

func TestV2VectorsMatchReferenceVerifier(t *testing.T) {
	m, tr := loadManifestFrom(t, vectorDirV2)
	if m.ContractVersion != "2.1.0" || m.Cia != 2 {
		t.Fatalf("manifest is contract %s cia %d, want 2.1.0 cia 2", m.ContractVersion, m.Cia)
	}
	runVectorSet(t, m, tr, m.Cia, "")
}

// A major 2 verifier runs the v1 set as well as v2; the field decides which
// v1 expectations hold for it.
func TestV1VectorsMatchMajor2ReferenceVerifier(t *testing.T) {
	m, tr := loadManifest(t)
	runVectorSet(t, m, tr, 2, "")
}

// checkDelivery runs the section 6 checks and the section 7 reading of the
// section 6.1 signal against one delivery vector.
func checkDelivery(t *testing.T, v vector) {
	t.Helper()
	envSet, dir := materialize(t, *v.Layout)
	data, code := deliver(envSet, dir)
	withheld := withheldReason(envSet, dir, v.Layout.Unavailable)
	if v.Expect.OK {
		if code != "" {
			t.Fatalf("expected success, got %s", code)
		}
		if string(data) != v.Layout.Content {
			t.Fatalf("delivered %q, want %q", data, v.Layout.Content)
		}
	} else if code != v.Expect.Error {
		t.Fatalf("got %q, want %q", code, v.Expect.Error)
	}
	if withheld != v.Expect.Withheld {
		t.Fatalf("withheld reason %q, want %q", withheld, v.Expect.Withheld)
	}
}

// The v2 set carries the delivery-signal vectors: each reason code, and each
// way the signal is ignored or read as plain absent.
func TestV2DeliverySignalCoverage(t *testing.T) {
	m, _ := loadManifestFrom(t, vectorDirV2)
	withheld := map[string]bool{}
	plainAbsent, ignored := 0, 0
	for _, v := range m.Vectors {
		if v.Kind != "delivery" {
			continue
		}
		switch {
		case v.Expect.Withheld != "":
			withheld[v.Expect.Withheld] = true
		case v.Expect.OK && v.Layout.Unavailable != nil:
			ignored++
		case v.Expect.Error == "identity_dir_missing" && v.Layout.Unavailable != nil:
			plainAbsent++
		}
	}
	for c := range knownReasons {
		if !withheld[c] {
			t.Errorf("no withheld vector for reason %q", c)
		}
	}
	if plainAbsent == 0 || ignored == 0 {
		t.Errorf("want plain-absent and ignored cases, got %d and %d", plainAbsent, ignored)
	}
}

// A driven assertion is never human-graded and never names a human, and a
// verifier tells it from the automated origins by the value alone.
func TestV2DrivenInvariants(t *testing.T) {
	m, _ := loadManifestFrom(t, vectorDirV2)
	driven := 0
	for _, v := range m.Vectors {
		if v.Kind != "token" || !v.Expect.OK {
			continue
		}
		parts := strings.Split(v.Token, ".")
		claims, ok := decodeObject(parts[1])
		if !ok {
			t.Fatalf("%s: bad payload", v.ID)
		}
		if claims["origin"] != "driven" {
			continue
		}
		driven++
		if sub, _ := claims["sub"].(string); strings.HasPrefix(sub, "human:") {
			t.Errorf("%s: a passing driven vector names a human sub %q", v.ID, sub)
		}
		if v.Expect.Grade != "workload" || strings.HasPrefix(v.Expect.Actor, "human:") {
			t.Errorf("%s: a passing driven vector is graded %q for %q", v.ID, v.Expect.Grade, v.Expect.Actor)
		}
	}
	if driven == 0 {
		t.Fatal("no passing driven vector")
	}
}

// The v1 set stays the test of a major 1 verifier: a vector marked as not
// applying to major 2 (the cia 2 token) is unsupported there, and a major 2
// verifier reads the same token as valid.
func TestV1UnsupportedVectorIsMajor1Only(t *testing.T) {
	m, tr := loadManifest(t)
	found := 0
	for _, v := range m.Vectors {
		if len(v.VerifierMajors) == 0 || appliesTo(v, 2) {
			continue
		}
		found++
		if _, code := verifyTokenUpTo(tr, v, 1); code != "contract_version_unsupported" {
			t.Fatalf("%s: major 1 verifier got %q", v.ID, code)
		}
		got, code := verifyTokenUpTo(tr, v, 2)
		if code != "" || got.Grade != "workload" {
			t.Fatalf("%s: major 2 verifier got %q (%+v), want the token accepted", v.ID, code, got)
		}
	}
	if found == 0 {
		t.Fatal("no v1 vector carries verifier_majors excluding major 2")
	}
}

// A vector whose expected outcome depends on the verifier's major carries
// verifier_majors: every token vector expecting contract_version_unsupported
// for a cia above 1, and no marked vector lists a major at or above its own
// token's cia. The field set is exactly one vector per set.
func TestVerifierMajorsMarksEveryMajorDependentVector(t *testing.T) {
	for _, tc := range []struct {
		dir  string
		want []int
	}{
		{vectorDir, []int{1}},
		{vectorDirV2, []int{1, 2}},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			m, _ := loadManifestFrom(t, tc.dir)
			marked := 0
			for _, v := range m.Vectors {
				if len(v.VerifierMajors) > 0 {
					marked++
					if !reflect.DeepEqual(v.VerifierMajors, tc.want) {
						t.Errorf("%s: verifier_majors %v, want %v", v.ID, v.VerifierMajors, tc.want)
					}
				}
				if v.Kind != "token" {
					continue
				}
				parts := strings.Split(v.Token, ".")
				if len(parts) < 2 {
					continue
				}
				claims, ok := decodeObject(parts[1])
				if !ok {
					// An undecodable payload carries no cia, so its outcome
					// cannot depend on the verifier's major.
					continue
				}
				cia, _ := asInt(claims["cia"])
				if cia > 1 && v.Expect.Error == "contract_version_unsupported" && len(v.VerifierMajors) == 0 {
					t.Errorf("%s: expects contract_version_unsupported for cia %d without verifier_majors", v.ID, cia)
				}
				for _, major := range v.VerifierMajors {
					if int64(major) >= cia {
						t.Errorf("%s: verifier_majors lists %d, not below its token's cia %d", v.ID, major, cia)
					}
				}
			}
			if marked != 1 {
				t.Errorf("%d vectors carry verifier_majors, want exactly 1", marked)
			}
		})
	}
}
