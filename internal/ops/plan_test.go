package ops

import (
	"strings"
	"testing"

	"github.com/dvmrry/akamai-prolexic/internal/ncf"
)

// "0 deployed ACL rules" read as an empty ACL when the rules were never
// fetched: the text must say they weren't read, and why.
func TestPlanTextSaysWhenDeployedRulesWerentRead(t *testing.T) {
	for _, tt := range []struct {
		checks ncf.Checks
		want   string
	}{
		{ncf.Checks{LiveChecksRan: true}, "deployed ACL rules not read (no alias in the file is referenced by a rule)"},
		{ncf.Checks{LiveChecksRan: true, DeployedRulesRead: true, DeployedRules: 3}, "3 deployed ACL rules"},
		{ncf.Checks{LiveChecksRan: true, DeployedRulesRead: true}, "0 deployed ACL rules"},
	} {
		var b strings.Builder
		if err := writeChecks(&b, tt.checks, true); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.want) {
			t.Errorf("checks %+v: text = %q, want %q", tt.checks, b.String(), tt.want)
		}
	}
}

// A finding names the value it is about, and that value may be the line break
// it reports: printed raw, the finding itself would forge the next line of a
// CI log. Each finding stays one line.
func TestFindingsTextIsOneLinePerFinding(t *testing.T) {
	fs := []ncf.Finding{
		{Severity: ncf.Error, Code: "control_character", Alias: "block-v4", Entry: "198.51.100.7/32\n::error::forged", Message: "cidr holds a line break or tab"},
		{Severity: ncf.Error, Code: "entry", Alias: "block\tv4", Entry: "x", Message: "bad\nentry"},
	}
	var b strings.Builder
	if err := writeFindings(&b, fs); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != len(fs) || strings.Contains(b.String(), "\t") {
		t.Errorf("text = %q; want one line per finding, no tabs", b.String())
	}
}
