package ncf

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// testChecker is the default checker minus the documentation ranges and AS
// numbers, which synthetic fixtures must use; everything else is real.
func testChecker() *Checker {
	c := NewChecker(time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC))
	c.Bogons = slices.DeleteFunc(slices.Clone(c.Bogons), func(p netip.Prefix) bool { return slices.Contains(DocumentationRanges, p) })
	c.ReservedASNs = slices.DeleteFunc(slices.Clone(c.ReservedASNs), func(r ASNRange) bool { return slices.Contains(DocumentationASNs, r) })
	return c
}

func testFile(aliases ...Alias) *File {
	return &File{
		Schema: DesiredSchemaID, AccountID: "A-EXAMPLE",
		OwnSpace: OwnSpace{Prefixes: []string{"203.0.113.0/24"}},
		Aliases:  aliases,
	}
}

func entries(ss ...string) []Entry {
	out := make([]Entry, len(ss))
	for i, s := range ss {
		out[i] = Entry{CIDR: s}
	}
	return out
}

// codes renders findings as "severity code alias entry" for comparison.
func codes(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s %s", f.Severity, f.Code, f.Alias, f.Entry)))
	}
	return out
}

func TestValidateClean(t *testing.T) {
	f := testFile(Alias{Name: "block-v4", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: entries("192.0.2.0/24", "GEO::US", "ASN::64500")})
	if fs := testChecker().Validate(f, nil); len(fs) != 0 {
		t.Errorf("findings = %v", codes(fs))
	}
}

func TestValidateFindings(t *testing.T) {
	expired := Entry{CIDR: "198.51.100.0/24", Expires: "2026-10-13"}
	badDate := Entry{CIDR: "198.51.100.64/26", Added: "14/10/2026"}
	f := &File{Schema: "prolexic.desired.v0", OwnSpace: OwnSpace{Prefixes: []string{"203.0.113.0/24", "nope"}}, Aliases: []Alias{
		{Name: "block-v4", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: append(entries(
			"192.0.2.1/24",                 // host bits
			"10.1.0.0/16",                  // RFC 1918
			"100.64.0.0/10",                // CGNAT
			"0.0.0.0/0",                    // default route
			"203.0.113.128/25",             // own space
			"192.0.2.0/25", "192.0.2.0/25", // duplicate
			"192.0.2.0/26", // contained in /25
			"GEO::ZZ",
		), expired, badDate)},
		{Name: "allow", ID: 1, Type: "LIST", Role: "maybe", Entries: entries("203.0.113.0/24")},
		{Name: "Bad", ID: -1, Type: "DIPA", Role: RoleAllow},
	}}
	got := codes(testChecker().Validate(f, nil))
	want := []string{
		"error schema",
		"error account_id",
		"error own_space_prefix  nope",
		"error entry block-v4 192.0.2.1/24",
		"error bogon block-v4 10.1.0.0/16",
		"error bogon block-v4 100.64.0.0/10",
		"error count_limit Bad",
		"error bogon block-v4 0.0.0.0/0",
		"error own_space block-v4 203.0.113.128/25",
		"error duplicate_entry block-v4 192.0.2.0/25",
		"error entry block-v4 GEO::ZZ",
		"warning expired block-v4 198.51.100.0/24",
		"error metadata_date block-v4 198.51.100.64/26",
		"warning contained block-v4 192.0.2.0/26",
		"warning contained block-v4 198.51.100.64/26",
		"error duplicate_alias allow",
		"error alias_type allow",
		"error alias_role allow",
		"error alias_name Bad",
		"error alias_id Bad",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("findings:\n got  %q\n want %q", got, want)
	}
}

func TestValidateAllowSideMayHoldOwnSpace(t *testing.T) {
	f := testFile(Alias{Name: "trusted", ID: 1, Type: "SOURCE", Role: RoleAllow, Entries: entries("203.0.113.0/24")})
	if fs := testChecker().Validate(f, nil); len(fs) != 0 {
		t.Errorf("findings = %v", codes(fs))
	}
}

func TestValidateDefaultBogonsRejectDocumentationRanges(t *testing.T) {
	f := testFile(Alias{Name: "block-v4", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: entries("192.0.2.0/24")})
	got := codes(NewChecker(time.Now()).Validate(f, nil))
	if !slices.Contains(got, "error bogon block-v4 192.0.2.0/24") {
		t.Errorf("findings = %v", got)
	}
}

func TestValidateRequiresCanonicalForm(t *testing.T) {
	f := testFile(Alias{Name: "block-v4", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: entries("192.0.2.0/24")})
	canon, err := Canonical(f)
	if err != nil {
		t.Fatal(err)
	}
	if fs := testChecker().Validate(f, canon); len(fs) != 0 {
		t.Errorf("canonical: findings = %v", codes(fs))
	}
	hand := strings.Replace(string(canon), "  ", "    ", 1)
	if got := codes(testChecker().Validate(f, []byte(hand))); !slices.Equal(got, []string{"error not_canonical"}) {
		t.Errorf("hand-edited: findings = %v", got)
	}
}

func TestValidateContainedScalesToBigAliases(t *testing.T) {
	var es []Entry
	for i := range 19999 {
		es = append(es, Entry{CIDR: netip.AddrFrom4([4]byte{198, 18 + byte(i>>16), byte(i >> 8), byte(i)}).String() + "/32"})
	}
	es = append(es, Entry{CIDR: "198.18.0.0/24"}) // covers 256 of them
	f := testFile(Alias{Name: "big", ID: 1, Type: "BIG", Role: RoleDeny, Entries: es})
	c := testChecker()
	c.Bogons = nil // 198.18/15 is benchmarking space, a bogon elsewhere
	start := time.Now()
	n := 0
	for _, x := range c.Validate(f, nil) {
		if x.Code == "contained" {
			n++
		}
	}
	if n != 256 {
		t.Errorf("contained = %d, want 256", n)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("validate took %s on 20,000 entries", d)
	}
}

func TestValidateDIPAHoldsOwnSpaceWhateverItsRole(t *testing.T) {
	// export writes role deny for every alias; a DIPA alias lists our
	// protected destinations, which are own space by definition.
	f := testFile(Alias{Name: "protected-dst", ID: 2, Type: "DIPA", Role: RoleDeny, Entries: entries("203.0.113.0/25")})
	if fs := testChecker().Validate(f, nil); len(fs) != 0 {
		t.Errorf("findings = %v", codes(fs))
	}
}

// A pasted string can carry characters that don't show, so a reviewer
// approves what they can't see: every string in the file is checked, and the
// finding says which field and which character.
func TestValidateRefusesInvisibleCharacters(t *testing.T) {
	zw := string(rune(0x200b))
	for field, mut := range map[string]func(f *File){
		"$schema":         func(f *File) { f.JSONSchema = "schemas/desired.json" + zw },
		"accountId":       func(f *File) { f.AccountID += zw },
		"ownSpace prefix": func(f *File) { f.OwnSpace.Prefixes[0] += zw },
		"ownSpace alias":  func(f *File) { f.OwnSpace.Aliases = []string{"protected" + zw} },
		"alias name":      func(f *File) { f.Aliases[0].Name = "block" + zw + "-v4" },
		"cidr":            func(f *File) { f.Aliases[0].Entries[0].CIDR += zw },
		"ticket":          func(f *File) { f.Aliases[0].Entries[0].Ticket = "SEC-1" + zw },
		"reason":          func(f *File) { f.Aliases[0].Entries[0].Reason = "scan" + string(rune(0x202e)) + "ner" },
		"expires":         func(f *File) { f.Aliases[0].Entries[0].Expires = "2027-01-01" + zw },
	} {
		f := testFile(Alias{Name: "block-v4", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: entries("192.0.2.0/24")})
		mut(f)
		fs := testChecker().Validate(f, nil)
		i := slices.IndexFunc(fs, func(x Finding) bool { return x.Code == "invisible_character" })
		if i < 0 || fs[i].Severity != Error || !strings.HasPrefix(fs[i].Message, field+" ") || !strings.Contains(fs[i].Message, "U+") {
			t.Errorf("%s: findings = %+v", field, fs)
		}
	}
	// Ordinary non-ASCII text in a reason is fine.
	f := testFile(Alias{Name: "block-v4", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: []Entry{{CIDR: "192.0.2.0/24", Reason: "caf" + string(rune(0xe9)) + " scanner " + string(rune(0x2192)) + " blocked"}}})
	if fs := testChecker().Validate(f, nil); len(fs) != 0 {
		t.Errorf("plain non-ASCII: %v", codes(fs))
	}
}

// The entry-count limits depend only on the type, which the file states, so
// they are offline checks: validate and add catch them before any read.
func TestValidateCountLimits(t *testing.T) {
	hosts := func(n int) []Entry {
		var es []Entry
		for i := range n {
			es = append(es, Entry{CIDR: fmt.Sprintf("192.0.2.%d/32", i)})
		}
		return es
	}
	tests := []struct {
		typ  string
		n    int
		want bool
	}{
		{"SOURCE", 0, true}, {"SOURCE", 1, false}, {"SOURCE", 50, false}, {"SOURCE", 51, true},
		{"DIPA", 0, true}, {"DIPA", 1, false}, {"DIPA", 51, true},
		{"BIG", 51, false}, {"BIG", 50, true},
	}
	for _, tt := range tests {
		role := RoleDeny
		if tt.typ == "DIPA" {
			role = RoleDestination
		}
		f := testFile(Alias{Name: "some-alias", ID: 1, Type: tt.typ, Role: role, Entries: hosts(tt.n)})
		f.OwnSpace.Prefixes = nil
		got := slices.Contains(codes(testChecker().Validate(f, nil)), "error count_limit some-alias")
		if got != tt.want {
			t.Errorf("%s with %d entries: count_limit = %t, want %t", tt.typ, tt.n, got, tt.want)
		}
	}
}

// Every string in the desired file is one line. A ticket holding a newline
// and then a CI logging command passed validate, and anything printing the
// plan into a CI log would have run it.
func TestValidateRefusesLineBreaksAndTabs(t *testing.T) {
	for _, s := range []string{"SEC-1\n::error::forged", "SEC-1\r", "SEC\t1"} {
		f := testFile(Alias{Name: "block-v4", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: []Entry{{CIDR: "192.0.2.0/24", Ticket: s, Reason: "r"}}})
		fs := testChecker().Validate(f, nil)
		if i := slices.IndexFunc(fs, func(x Finding) bool { return x.Severity == Error && strings.HasPrefix(x.Message, "ticket ") }); i < 0 {
			t.Errorf("%q: findings = %v", s, codes(fs))
		}
	}
}

// An entry naming a reserved AS number matches nothing, and NCF refuses it
// (live: 400 INVALID_ASN for 64500), so validate refuses it first. An
// unallocated public number stays NCF's call. The default checker is used:
// testChecker allows the documentation numbers fixtures use.
func TestValidateReservedASNs(t *testing.T) {
	tests := []struct {
		asn      string
		reserved bool
	}{
		{"1", false}, {"23455", false}, {"23456", true}, {"23457", false},
		{"64495", false}, {"64496", true}, {"64500", true}, {"64511", true}, {"64512", true}, {"65534", true},
		{"65535", true}, {"65536", true}, {"65551", true}, {"65552", false},
		{"4199999999", false}, {"4200000000", true}, {"4294967294", true}, {"4294967295", true},
	}
	c := NewChecker(time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC))
	for _, tt := range tests {
		f := testFile(Alias{Name: "block-asn", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: entries("ASN::" + tt.asn)})
		got := slices.ContainsFunc(c.Validate(f, nil), func(x Finding) bool { return x.Code == "asn_reserved" })
		if got != tt.reserved {
			t.Errorf("ASN::%s: asn_reserved = %v, want %v", tt.asn, got, tt.reserved)
		}
	}
	f := testFile(Alias{Name: "block-asn", ID: 1, Type: "SOURCE", Role: RoleDeny, Entries: entries("ASN::64500")})
	if fs := c.Validate(f, nil); len(fs) != 1 || fs[0].Message != "AS64500 is reserved (documentation, 64496–64511): it never originates internet traffic, so no rule can match it" {
		t.Errorf("findings = %+v", fs)
	}
}

// A DIPA alias holds destination IPs only. The type is the file's, so the
// check is offline: validate, add and remove refuse a GEO:: or ASN:: entry in
// one before any read.
func TestValidateGeoASNOnlyOnSourceSideTypes(t *testing.T) {
	f := testFile(
		Alias{Name: "dst", ID: 1, Type: "DIPA", Role: RoleDestination, Entries: entries("203.0.113.0/26", "GEO::US", "ASN::64500")},
		Alias{Name: "block-v4", ID: 2, Type: "SOURCE", Role: RoleDeny, Entries: entries("GEO::US", "ASN::64500")},
	)
	if got := codes(testChecker().Validate(f, nil)); !slices.Equal(got, []string{"error entry_type dst GEO::US", "error entry_type dst ASN::64500"}) {
		t.Errorf("findings = %q", got)
	}
}

// ipVersion is checked for invisible characters like every other field, so
// a pasted zero-width space reads as one, not as a wrong IP version (review
// of PR 10, #8).
func TestValidateInvisibleIPVersion(t *testing.T) {
	f := testFile(Alias{Name: "block-new", Type: "SOURCE", IPVersion: "V4\u200b", Role: RoleDeny, Entries: entries("192.0.2.0/25")})
	if got := codes(testChecker().Validate(f, nil)); !slices.Contains(got, "error invisible_character block-new") {
		t.Errorf("findings = %q", got)
	}
}
