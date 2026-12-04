package ops

import (
	"strings"
	"testing"

	"github.com/dvmrry/akamai-prolexic/internal/ncf"
)

// A removed entry's fields can't break the text out of its line: a CI log
// would show, or a runner execute, what follows a line break.
func TestPruneTextKeepsEachEntryOnItsLine(t *testing.T) {
	d := &PruneDoc{File: "desired.json", Ticket: "SEC-1", Today: "2026-10-14", Aliases: []ncf.Pruned{{
		Alias:   "block-v4\n##[command]a",
		Entries: []ncf.Entry{{CIDR: "198.51.100.9/32\n##[command]b", Expires: "2026-10-01\r##[command]c"}},
	}}}
	var b strings.Builder
	if err := d.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(line, "##") || strings.Contains(line, "\r") {
			t.Errorf("line %q", line)
		}
	}
}
