package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoad_MintDeadline(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		want    time.Duration
		wantErr string
	}{
		{name: "absent uses the default", yaml: "github:\n  owner: o\n", want: DefaultMintDeadline},
		{name: "a duration", yaml: "mint_deadline: 5s\n", want: 5 * time.Second},
		{name: "zero is refused naming the key", yaml: "mint_deadline: 0s\n", wantErr: "mint_deadline"},
		{name: "bare zero is refused naming the key", yaml: "mint_deadline: 0\n", wantErr: "mint_deadline"},
		{name: "negative is refused naming the key", yaml: "mint_deadline: -3s\n", wantErr: "mint_deadline"},
		{name: "unparsable is refused naming the key", yaml: "mint_deadline: soon\n", wantErr: "mint_deadline"},
		{name: "a number with no unit is refused naming the key", yaml: "mint_deadline: 12\n", wantErr: "mint_deadline"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeTemp(t, tc.yaml))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one naming %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.MintDeadlineDuration(); got != tc.want {
				t.Errorf("MintDeadlineDuration = %s, want %s", got, tc.want)
			}
		})
	}
}
