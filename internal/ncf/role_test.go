package ncf

import (
	"strings"
	"testing"
)

func TestRefersTo(t *testing.T) {
	for addr, want := range map[string]bool{
		"block-v4":                       true,
		"SRC::A-EXAMPLE::block-v4":       true,
		"DST::A-EXAMPLE::block-v4":       true,
		"SRC::A-EXAMPLE::block-v4-extra": false,
		"SRC::A-EXAMPLE::other-block-v4": false,
		"block-v4-old":                   false,
		"any":                            false,
	} {
		if got := refersTo(addr, "block-v4"); got != want {
			t.Errorf("refersTo(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestDerivedRole(t *testing.T) {
	rules := RulesByIndex([]ACLRule{
		{Index: 1, Action: "deny", Source: "SRC::A-EXAMPLE::block-v4", Destination: "protected-dst"},
		{Index: 2, Action: "permit", Source: "SRC::A-EXAMPLE::trusted", Destination: "protected-dst"},
		{Index: 3, Action: "DENY", Source: "SRC::A-EXAMPLE::trusted", Destination: "any"},
		{Index: 4, Action: "deny", Source: "SRC:A-EXAMPLE:block-v4", Destination: "any"},
		{Index: 5, Action: "deny", Source: "SRC:A-EXAMPLE:block-v4", Destination: "block-v4"},
		{Index: 6, Action: "permit", Source: "SRC::A-EXAMPLE::partner", Destination: "any"},
	})
	tests := []struct {
		name    string
		indexes []int
		want    Role
		ok      bool
	}{
		{"block-v4", []int{1}, RoleDeny, true},
		{"protected-dst", []int{1, 2}, RoleDestination, true}, // destination only: where the rules apply
		{"partner", []int{6}, RoleAllow, true},
		// Rule 3 denies trusted but isn't among its indexes (a deployment
		// between the reads): unverified, not the allow rule 2 alone says.
		{"trusted", []int{2}, "", false},
		{"trusted", []int{2, 3}, RoleDeny, true}, // any deny-source use makes it deny
		{"unused", nil, "", false},
		{"block-v4", []int{9}, "", false}, // index not in the deployed version
		// An index that resolves to a rule not naming the alias in a known
		// form is unknown, never allow: that would switch checks off.
		{"block-v4", []int{4}, "", false},
		{"BLOCK-V4", []int{1}, RoleDeny, true}, // case-insensitive
		// A recognised destination must not mask a deny source in a form we
		// don't recognise.
		{"block-v4", []int{5}, "", false},
	}
	for _, tt := range tests {
		got, ok := DerivedRole(tt.name, "", tt.indexes, rules)
		if got != tt.want || ok != tt.ok {
			t.Errorf("DerivedRole(%s, %v) = %q, %v; want %q, %v", tt.name, tt.indexes, got, ok, tt.want, tt.ok)
		}
	}
}

func TestMentionsIsWholeName(t *testing.T) {
	for addr, want := range map[string]bool{
		"SRC::A-EXAMPLE::edge-block": false, // "edge" is part of a longer name
		"SRC:A-EXAMPLE:edge":         true,  // an unrecognised form of the whole name
		"edge":                       true,
		"edgex edge":                 true,
		"A-EDGE-X::other":            false,
	} {
		if got := mentions(addr, "edge"); got != want {
			t.Errorf("mentions(%q, edge) = %v, want %v", addr, got, want)
		}
	}
	// The round-11 case: a destination alias whose name is part of the
	// source alias's name in its own rule derives destination, not unknown.
	rules := RulesByIndex([]ACLRule{{Index: 1, Action: "deny", Source: "SRC::A-EXAMPLE::edge-block", Destination: "edge"}})
	if r, ok := DerivedRole("edge", "", []int{1}, rules); r != RoleDestination || !ok {
		t.Errorf("DerivedRole(edge) = %q, %v; want destination", r, ok)
	}
}

// A rule the alias is used by but that isn't in the rule map (no parsed
// details) could be a deny: the side is unverified, not derived from the
// rules that are readable. Duplicated indexes are unknown the same way.
func TestDerivedRoleNeedsEveryRule(t *testing.T) {
	permit := ACLRule{Index: 1, Action: "permit", Source: "SRC::A-EXAMPLE::block-v4", Destination: "protected-dst"}
	if role, ok := DerivedRole("block-v4", "", []int{1, 2}, RulesByIndex([]ACLRule{permit})); ok {
		t.Errorf("rule 2 missing: derived %s", role)
	}
	deny := ACLRule{Index: 1, Action: "deny", Source: "SRC::A-EXAMPLE::block-v4", Destination: "protected-dst"}
	if role, ok := DerivedRole("block-v4", "", []int{1}, RulesByIndex([]ACLRule{deny, permit})); ok {
		t.Errorf("index 1 duplicated: derived %s", role)
	}
	if role, ok := DerivedRole("block-v4", "", []int{1}, RulesByIndex([]ACLRule{permit})); !ok || role != RoleAllow {
		t.Errorf("every rule readable: %s %v", role, ok)
	}
}

// The alias list's rule indexes and the deployed rules come from separate
// reads: a deployed rule that names the alias but isn't among its indexes
// (a deployment between the reads) leaves the side unverified.
func TestDerivedRoleSeesUnlistedRules(t *testing.T) {
	rules := RulesByIndex([]ACLRule{
		{Index: 1, Action: "permit", Source: "SRC::A-EXAMPLE::block-v4", Destination: "any"},
		{Index: 2, Action: "deny", Source: "SRC::A-EXAMPLE::block-v4", Destination: "protected-dst"},
	})
	if role, ok := DerivedRole("block-v4", "", []int{1}, rules); ok {
		t.Errorf("deny rule 2 unlisted: derived %s", role)
	}
	other := RulesByIndex([]ACLRule{
		{Index: 1, Action: "permit", Source: "SRC::A-EXAMPLE::block-v4", Destination: "any"},
		{Index: 2, Action: "deny", Source: "SRC::A-EXAMPLE::other", Destination: "any"},
	})
	if role, ok := DerivedRole("block-v4", "", []int{1}, other); !ok || role != RoleAllow {
		t.Errorf("an unlisted rule about another alias: %s %v", role, ok)
	}
}

// A deployed rule the scan can't see can't verify a side. Two ways one used
// to hide: at an index another rule shares (dropped as a duplicate), and
// without a parsed form (dropped by the adapter). Both are kept; either
// naming the alias leaves its side unverified.
func TestDerivedRoleSeesEveryRule(t *testing.T) {
	permit := ACLRule{Index: 1, Action: "permit", Source: "SRC::A-EXAMPLE::block-v4", Destination: "any"}
	deny := ACLRule{Index: 2, Action: "deny", Source: "SRC::A-EXAMPLE::block-v4", Destination: "protected-dst"}
	other := ACLRule{Index: 2, Action: "permit", Source: "SRC::A-EXAMPLE::other", Destination: "any"}
	if role, ok := DerivedRole("block-v4", "", []int{1}, RulesByIndex([]ACLRule{permit, deny, other})); ok {
		t.Errorf("unlisted deny at a duplicated index: derived %s", role)
	}
	unparsed := ACLRule{Index: 2, Text: "deny ip SRC::A-EXAMPLE::block-v4 any"}
	if role, ok := DerivedRole("block-v4", "", []int{1}, RulesByIndex([]ACLRule{permit, unparsed})); ok {
		t.Errorf("unlisted unparsed rule naming the alias: derived %s", role)
	}
	if role, ok := DerivedRole("block-v4", "", []int{1, 2}, RulesByIndex([]ACLRule{permit, unparsed})); ok {
		t.Errorf("listed unparsed rule: derived %s", role)
	}
}

// An IPv6 literal that ends in an alias's name (2001:db8::cafe, alias cafe)
// is an address, not a reference to the alias.
func TestRefersToIgnoresAddresses(t *testing.T) {
	for _, addr := range []string{"2001:db8::cafe", "2001:db8::cafe/128", "2001:db8::bad"} {
		name := addr[strings.LastIndex(addr, ":")+1:]
		name, _, _ = strings.Cut(name, "/")
		if refersTo(addr, name) {
			t.Errorf("refersTo(%q, %q)", addr, name)
		}
	}
	if !refersTo("SRC::A-EXAMPLE::cafe", "cafe") || !refersTo("cafe", "cafe") {
		t.Error("real references to cafe are no longer recognised")
	}
}

// Rule indexes count from 1 per IP version, so a V4 and a V6 rule can share
// an index. An alias's indexes are within its own IP version: each side is
// derived from its own family's rule, not left unverified for sharing an
// index with the other's. A rule whose IP version isn't known still counts
// at its index for either family.
func TestDerivedRoleKeysRulesByIPVersion(t *testing.T) {
	v4 := ACLRule{IPVersion: "V4", Index: 1, Action: "permit", Source: "SRC::A-EXAMPLE::example-a", Destination: "protected-dst"}
	v6 := ACLRule{IPVersion: "v6", Index: 1, Action: "deny", Source: "SRC::A-EXAMPLE::example-b", Destination: "protected-dst-v6"}
	rules := RulesByIndex([]ACLRule{v4, v6})
	for _, tt := range []struct {
		name, ipVersion string
		want            Role
		ok              bool
	}{
		{"example-a", "V4", RoleAllow, true},
		{"example-b", "V6", RoleDeny, true},
		{"protected-dst", "V4", RoleDestination, true},
		// A V6 alias listing index 1 means the V6 rule, which doesn't name it.
		{"example-a", "V6", "", false},
		// An alias of unknown family can't say which rule its index means.
		{"example-a", "", "", false},
	} {
		got, ok := DerivedRole(tt.name, tt.ipVersion, []int{1}, rules)
		if got != tt.want || ok != tt.ok {
			t.Errorf("DerivedRole(%s, %s) = %q, %v; want %q, %v", tt.name, tt.ipVersion, got, ok, tt.want, tt.ok)
		}
	}
	// A rule of unknown family at the alias's index might be the alias's:
	// it still makes the side unverified.
	unknown := ACLRule{Index: 1, Action: "deny", Source: "SRC::A-EXAMPLE::example-a", Destination: "any"}
	if got, ok := DerivedRole("example-a", "V4", []int{1}, RulesByIndex([]ACLRule{v4, unknown})); ok {
		t.Errorf("an unknown-family rule at the index was ignored: %q", got)
	}
}
