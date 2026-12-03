package ncf_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/dvmrry/akamai-prolexic/internal/ncf"
)

// Live NCF refuses a DIPA entry outside the account (404 PREFIX_NOT_FOUND).
// The plan refuses it first, against the account space it can see:
// Prolexic Analytics' protected prefixes, the own-space aliases' live
// entries, the alias's own live entries, and the file's static list. What
// the file is about to add never counts: a change can't vouch for itself.

// dipaFile manages protected-dst (live 203.0.113.0/26, an own-space alias)
// alongside block-v4.
func dipaFile(dst ...string) *ncf.File {
	f := desired("192.0.2.0/25", "198.51.100.7")
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "protected-dst", ID: 102, Type: "DIPA", Role: ncf.RoleDestination, Entries: entries(dst...)})
	return f
}

// analytics reports 198.51.100.128/26 as a protected prefix (clear of
// block-v4, which denies 198.51.100.7).
var analytics = ncf.PlanOptions{MaxRemovals: ncf.DefaultMaxRemovals, LiveOwnSpace: live([]ncf.OwnSpacePrefix{{Prefix: netip.MustParsePrefix("198.51.100.128/26"), Source: "analytics example-a/site"}}, nil)}

func dipaCodes(p *ncf.Plan) []string {
	var out []string
	for _, c := range findingCodes(p.Findings) {
		if c != "warning contained protected-dst 203.0.113.8/29" { // incidental to the cases below
			out = append(out, c)
		}
	}
	return out
}

func TestPlanDIPAEntriesMustBeAccountSpace(t *testing.T) {
	tests := []struct {
		name string
		f    func() *ncf.File
		opts ncf.PlanOptions
		want []string
	}{
		{"outside everything", func() *ncf.File { return dipaFile("203.0.113.0/26", "192.0.2.200/32") }, analytics,
			[]string{"error dipa_not_own_space protected-dst 192.0.2.200/32"}},
		{"inside Analytics", func() *ncf.File { return dipaFile("203.0.113.0/26", "198.51.100.160/27") }, analytics, nil},
		{"inside its own live entries", func() *ncf.File { return dipaFile("203.0.113.0/26", "203.0.113.8/29") }, analytics, nil},
		// Passes, but the reviewer must see that only the static list vouches:
		// approving it is a claim that the account holds the prefix.
		{"inside the static list", func() *ncf.File {
			f := dipaFile("203.0.113.0/26", "203.0.113.128/25")
			f.OwnSpace.Prefixes = []string{"203.0.113.128/25"}
			return f
		}, analytics, []string{"warning dipa_own_space_static protected-dst 203.0.113.128/25"}},
		// The static list also holding it doesn't warn when another source does.
		{"inside Analytics and the static list", func() *ncf.File {
			f := dipaFile("203.0.113.0/26", "198.51.100.160/27")
			f.OwnSpace.Prefixes = []string{"198.51.100.128/26"}
			return f
		}, analytics, nil},
		// Wider than any account prefix: not inside one, even if it overlaps.
		{"covering a prefix", func() *ncf.File { return dipaFile("203.0.113.0/26", "198.51.100.128/25") }, analytics,
			[]string{"error dipa_not_own_space protected-dst 198.51.100.128/25"}},
		// An entry already live was accepted by NCF; only additions are checked.
		{"live entry outside", func() *ncf.File { return dipaFile("203.0.113.0/26") }, analytics, nil},
		{"Analytics skipped", func() *ncf.File { return dipaFile("203.0.113.0/26", "192.0.2.200/32") },
			ncf.PlanOptions{MaxRemovals: ncf.DefaultMaxRemovals, SkipLiveOwnSpace: true},
			[]string{"warning own_space_analytics_skipped", "warning dipa_own_space_unchecked protected-dst 192.0.2.200/32"}},
		// No protected prefixes at all: the account is unknown, not empty.
		{"Analytics reports none", func() *ncf.File { return dipaFile("203.0.113.0/26", "192.0.2.200/32") }, defaults,
			[]string{"warning dipa_own_space_unchecked protected-dst 192.0.2.200/32"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := world()
			if got := dipaCodes(plan(t, s, tt.f(), tt.opts)); !slices.Equal(got, tt.want) {
				t.Errorf("findings = %q, want %q", got, tt.want)
			}
		})
	}
}

// An own-space alias's live entries are account space; what the file is
// about to give it is not, or another DIPA alias's addition could vouch for
// itself through it.
func TestPlanDIPAOwnSpaceAliasesVouchOnlyWithLiveEntries(t *testing.T) {
	s := world()
	s.Add(ncf.LiveAlias{ID: 103, Name: "other-dst", Type: "DIPA", IPVersion: "V4", Editable: true, AccountID: "A-EXAMPLE"}, "203.0.113.200/32")
	f := dipaFile("203.0.113.0/26", "192.0.2.200/32") // protected-dst gains 192.0.2.200
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "other-dst", ID: 103, Type: "DIPA", Role: ncf.RoleDestination, Entries: entries("203.0.113.200/32", "203.0.113.4/32", "192.0.2.200/32")})
	got := dipaCodes(plan(t, s, f, analytics))
	// protected-dst is about to gain 192.0.2.200: that doesn't make it the
	// account's, for protected-dst or for other-dst.
	want := []string{
		"error dipa_not_own_space protected-dst 192.0.2.200/32",
		"error dipa_not_own_space other-dst 192.0.2.200/32",
	}
	// 203.0.113.4 is inside protected-dst's live /26, so other-dst may add it.
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}
