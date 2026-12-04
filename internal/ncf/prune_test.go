package ncf_test

import (
	"slices"
	"testing"

	"github.com/dvmrry/akamai-prolexic/internal/apperr"
	"github.com/dvmrry/akamai-prolexic/internal/ncf"
)

// pruneFile has two aliases with expired entries. The checker's today is
// 2026-10-14: an entry expiring on 2026-10-13 has expired, one expiring
// today hasn't yet.
func pruneFile() *ncf.File {
	f := desired()
	f.Aliases[0].Entries = []ncf.Entry{
		{CIDR: "192.0.2.0/25"},
		{CIDR: "198.51.100.7/32", Ticket: "SEC-1", Reason: "scanner", Added: "2026-09-01", Expires: "2026-10-13"},
		{CIDR: "198.51.100.8/32", Ticket: "SEC-2", Reason: "scanner", Expires: "2026-10-14"},
	}
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "block-v6", ID: 102, Type: "SOURCE", Role: ncf.RoleDeny, Entries: []ncf.Entry{
		{CIDR: "2001:db8::/48"},
		{CIDR: "2001:db8:1::/48", Ticket: "SEC-3", Reason: "botnet", Expires: "2026-01-31"},
	}})
	return f
}

func TestRemoveExpired(t *testing.T) {
	f := pruneFile()
	p, err := checker().RemoveExpired(f, canonical(t, f), ncf.PruneRequest{All: true, Ticket: "SEC-9"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Blocked() || len(p.Findings) != 0 {
		t.Fatalf("blocked = %v, findings = %v", p.Blocked(), changeCodes(p.Findings))
	}
	want := []ncf.Pruned{
		{Alias: "block-v4", Entries: []ncf.Entry{f.Aliases[0].Entries[1]}},
		{Alias: "block-v6", Entries: []ncf.Entry{f.Aliases[1].Entries[1]}},
	}
	if !slices.EqualFunc(p.Pruned, want, func(a, b ncf.Pruned) bool { return a.Alias == b.Alias && slices.Equal(a.Entries, b.Entries) }) {
		t.Errorf("pruned = %+v", p.Pruned)
	}
	if got := p.File.Aliases[0].Entries; len(got) != 2 || got[1].CIDR != "198.51.100.8/32" {
		t.Errorf("block-v4 keeps %+v; an entry expiring today stays", got)
	}
	if got := p.File.Aliases[1].Entries; len(got) != 1 || got[0].CIDR != "2001:db8::/48" {
		t.Errorf("block-v6 keeps %+v", got)
	}
	if len(f.Aliases[0].Entries) != 3 || len(f.Aliases[1].Entries) != 2 {
		t.Error("the input file changed")
	}
}

func TestRemoveExpiredFromNamedAliases(t *testing.T) {
	f := pruneFile()
	p, err := checker().RemoveExpired(f, canonical(t, f), ncf.PruneRequest{Aliases: []string{"block-v6"}, Ticket: "SEC-9"})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Pruned) != 1 || p.Pruned[0].Alias != "block-v6" {
		t.Errorf("pruned = %+v", p.Pruned)
	}
	if len(p.File.Aliases[0].Entries) != 3 {
		t.Error("block-v4 was pruned though not named")
	}
	// block-v4's expired entry is still there: a warning, which doesn't block.
	if p.Blocked() || !slices.Equal(changeCodes(p.Findings), []string{"warning expired 198.51.100.7/32"}) {
		t.Errorf("blocked = %v, findings = %v", p.Blocked(), changeCodes(p.Findings))
	}

	_, err = checker().RemoveExpired(f, canonical(t, f), ncf.PruneRequest{Aliases: []string{"block-v7"}, Ticket: "SEC-9"})
	if apperr.KindOf(err) != apperr.Validation {
		t.Errorf("an alias the file doesn't have: err = %v", err)
	}
}

func TestRemoveExpiredWithNothingExpired(t *testing.T) {
	f := desired("192.0.2.0/25")
	p, err := checker().RemoveExpired(f, canonical(t, f), ncf.PruneRequest{All: true, Ticket: "SEC-9"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Blocked() || len(p.Pruned) != 0 || p.Pruned == nil {
		t.Errorf("blocked = %v, pruned = %#v", p.Blocked(), p.Pruned)
	}
}

// A prune is blocked like any change: by an error in the result, so an
// alias it would empty, or a hand-edited file, stops the whole prune.
func TestRemoveExpiredBlocked(t *testing.T) {
	f := desired()
	f.Aliases[0].Entries = []ncf.Entry{{CIDR: "198.51.100.7/32", Ticket: "SEC-1", Expires: "2026-10-01"}}
	p, err := checker().RemoveExpired(f, canonical(t, f), ncf.PruneRequest{All: true, Ticket: "SEC-9"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Blocked() || !slices.Contains(changeCodes(p.Findings), "error count_limit ") {
		t.Errorf("emptying an alias: blocked = %v, findings = %v", p.Blocked(), changeCodes(p.Findings))
	}

	f = pruneFile()
	p, err = checker().RemoveExpired(f, append(canonical(t, f), '\n'), ncf.PruneRequest{All: true, Ticket: "SEC-9"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Blocked() || !slices.Contains(changeCodes(p.Findings), "error not_canonical ") {
		t.Errorf("hand-edited: blocked = %v, findings = %v", p.Blocked(), changeCodes(p.Findings))
	}
}

func TestRemoveExpiredNeedsAOneLineTicket(t *testing.T) {
	f := pruneFile()
	for _, ticket := range []string{"", " ", "SEC-1\nok"} {
		if _, err := checker().RemoveExpired(f, canonical(t, f), ncf.PruneRequest{All: true, Ticket: ticket}); apperr.KindOf(err) != apperr.Usage {
			t.Errorf("ticket %q: err = %v", ticket, err)
		}
	}
}

// Validate and prune agree on what has expired.
func TestExpired(t *testing.T) {
	today := checker().Today
	for expires, want := range map[string]bool{"": false, "2026-10-13": true, "2026-10-14": false, "2026-10-15": false, "2026-13-01": false} {
		if got := (ncf.Entry{CIDR: "198.51.100.7/32", Expires: expires}).Expired(today); got != want {
			t.Errorf("expires %q: expired = %v", expires, got)
		}
	}
}

// An expired entry that doesn't validate blocks the prune rather than
// leaving silently: its fields would go into the result unchecked. Nothing
// is pruned from a file with errors.
func TestRemoveExpiredRefusesAnInvalidFile(t *testing.T) {
	for name, bad := range map[string]ncf.Entry{
		"line break in cidr":   {CIDR: "198.51.100.9/32\nok", Expires: "2026-10-01"},
		"line break in ticket": {CIDR: "198.51.100.9/32", Ticket: "SEC-1\nok", Expires: "2026-10-01"},
		"bad added date":       {CIDR: "198.51.100.9/32", Added: "yesterday", Expires: "2026-10-01"},
	} {
		f := pruneFile()
		f.Aliases[0].Entries = append(f.Aliases[0].Entries, bad)
		p, err := checker().RemoveExpired(f, nil, ncf.PruneRequest{All: true, Ticket: "SEC-9"})
		if err != nil {
			t.Fatal(err)
		}
		if !p.Blocked() || len(p.Pruned) != 0 {
			t.Errorf("%s: blocked = %v, pruned = %+v, findings = %v", name, p.Blocked(), p.Pruned, changeCodes(p.Findings))
		}
	}
}

// Every alias is pruned only when asked for: an empty list of names is an
// error, never every alias, and so are a blank name and both at once.
func TestRemoveExpiredNeedsItsAliasesNamed(t *testing.T) {
	f := pruneFile()
	for name, req := range map[string]ncf.PruneRequest{
		"none":  {Ticket: "SEC-9"},
		"empty": {Aliases: []string{}, Ticket: "SEC-9"},
		"blank": {Aliases: []string{" "}, Ticket: "SEC-9"},
		"both":  {Aliases: []string{"block-v4"}, All: true, Ticket: "SEC-9"},
	} {
		if _, err := checker().RemoveExpired(f, canonical(t, f), req); apperr.KindOf(err) != apperr.Usage {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
