package main

import (
	"reflect"
	"testing"
)

func TestPackagePatterns(t *testing.T) {
	tests := []struct {
		name  string
		paths []string
		want  []string
	}{
		{"go file", []string{"internal/deadline/deadline.go"}, []string{"./internal/deadline"}},
		{"test file", []string{"internal/deadline/deadline_test.go"}, []string{"./internal/deadline"}},
		{"non-go only", []string{"README.md", "go.mod"}, nil},
		{"duplicate package", []string{"internal/mint/a.go", "internal/mint/b_test.go"}, []string{"./internal/mint"}},
		{"root package", []string{"main.go"}, []string{"."}},
		{"nested directory", []string{"internal/tools/gotestfiles/main.go"}, []string{"./internal/tools/gotestfiles"}},
		{"two packages sorted", []string{"internal/deadline/deadline.go", "cmd/gatekeeper/main.go"}, []string{"./cmd/gatekeeper", "./internal/deadline"}},
		{"mixed", []string{"README.md", "cmd/gatekeeper/main.go"}, []string{"./cmd/gatekeeper"}},
		{"leading dot slash", []string{"./cmd/gatekeeper/main.go"}, []string{"./cmd/gatekeeper"}},
		{"testdata maps to the enclosing package", []string{"internal/x/testdata/a.go", "internal/x/testdata/sub/b.go", "testdata/c.go"}, []string{".", "./internal/x"}},
		{"no paths", nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := packagePatterns(tc.paths); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("packagePatterns(%v) = %v, want %v", tc.paths, got, tc.want)
			}
		})
	}
}
