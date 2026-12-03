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
