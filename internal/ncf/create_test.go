package ncf_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/dvmrry/akamai-prolexic/internal/apperr"
	"github.com/dvmrry/akamai-prolexic/internal/ncf"
	"github.com/dvmrry/akamai-prolexic/internal/ncf/ncftest"
)

// An alias the file gives no id is one to create. The create activates on
// arrival, but no deployed rule can use a new alias, so it carries no
// traffic: apply creates aliases after every version verifies and before any
// activation, and a failed apply leaves a created alias for the next plan to
// adopt.

// newAliasFile changes block-v4 (198.51.100.7 out, 198.51.100.9 in) and
// creates block-new.
func newAliasFile(newEntries ...string) *ncf.File {
	if newEntries == nil {
		newEntries = []string{"198.51.100.32/27"}
	}
	f := desired("192.0.2.0/25", "198.51.100.9")
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "block-new", Type: "SOURCE", IPVersion: "V4", Role: ncf.RoleDeny, Entries: entries(newEntries...)})
	return f
}

func aliasPlan(p *ncf.Plan, name string) ncf.AliasPlan {
	i := slices.IndexFunc(p.Aliases, func(a ncf.AliasPlan) bool { return a.Name == name })
	if i < 0 {
		return ncf.AliasPlan{}
	}
	return p.Aliases[i]
}

func aliasResult(res *ncf.ApplyResult, name string) ncf.AliasApply {
	i := slices.IndexFunc(res.Aliases, func(a ncf.AliasApply) bool { return a.Name == name })
	if i < 0 {
		return ncf.AliasApply{}
	}
	return res.Aliases[i]
}

// liveByName is the store's alias named name, with entries; ok is false if
// none is.
func liveByName(s *ncftest.Store, name string) (ncf.LiveAlias, bool) {
	all, _ := s.ListAliases(context.Background())
	for _, l := range all {
		if l.Name == name {
			return s.Live(l.ID), true
		}
	}
	return ncf.LiveAlias{}, false
}

func TestPlanCreatesAnAliasTheFileGivesNoID(t *testing.T) {
	p := plan(t, world(), newAliasFile(), defaults)
	if len(p.Findings) != 0 {
		t.Fatalf("findings = %q", findingCodes(p.Findings))
	}
	ap := aliasPlan(p, "block-new")
	if !ap.Create || ap.ID != 0 || ap.ActiveVersion != "" || ap.Type != "SOURCE" || ap.IPVersion != "V4" ||
		ap.RoleSource != ncf.RoleFromFile || cidrsOf(ap.Add) != "198.51.100.32/27" || len(ap.Remove) != 0 || !p.Changes {
		t.Errorf("block-new = %+v", ap)
	}
	if ap := aliasPlan(p, "block-v4"); ap.Create {
		t.Errorf("block-v4 has an id; it isn't created: %+v", ap)
	}
}

func cidrsOf(es []ncf.Entry) string {
	var out []string
	for _, e := range es {
		out = append(out, e.CIDR)
	}
	return strings.Join(out, " ")
}

// The digest pins a create: the same entries under another IP version are
// another change.
func TestPlanDigestPinsACreate(t *testing.T) {
	s := world()
	a := plan(t, s, newAliasFile(), defaults)
	f := newAliasFile("ASN::64500") // valid as V4 or V6
	b := plan(t, s, f, defaults)
	f.Aliases[1].IPVersion = "V6"
	c := plan(t, s, f, defaults)
	if a.Digest == b.Digest || b.Digest == c.Digest || !aliasPlan(c, "block-new").Create {
		t.Errorf("digests: %s %s %s", a.Digest, b.Digest, c.Digest)
	}
}

func TestApplyCreatesAnAliasAfterVerifyingAndBeforeActivating(t *testing.T) {
	s := world()
	f := newAliasFile()
	res, err := apply(t, s, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Phase 1 creates block-v4's version; the alias is created next; only
	// then does anything activate.
	create, alias, activate := slices.Index(s.Calls, "CreateVersion"), slices.Index(s.Calls, "CreateAlias"), slices.Index(s.Calls, "Activate")
	if create < 0 || alias < create || activate < alias || s.Count("CreateAlias") != 1 {
		t.Errorf("calls = %v", s.Calls)
	}
	l, ok := liveByName(s, "block-new")
	if !ok || !ncf.SameEntries(l.Entries, []string{"198.51.100.32/27"}) || l.Type != "SOURCE" || l.IPVersion != "V4" || l.ProdVersion != "" {
		t.Fatalf("block-new = %+v (listed %v)", l, ok)
	}
	got := aliasResult(res, "block-new")
	if !got.AliasCreated || got.ID != l.ID || got.Status != ncf.StatusActive || got.Version != l.ActiveVersion || got.ActivatedAt == "" {
		t.Errorf("result = %+v", got)
	}
	// No rule uses it: the production wait doesn't wait for it, and block-v4
	// still deploys.
	if b := aliasResult(res, "block-v4"); b.Status != ncf.StatusDeployed {
		t.Errorf("block-v4 = %+v", b)
	}

	// verify finds it by name, and the reviewed plan verifies.
	vr, err := ncf.Verify(context.Background(), s, reviewedFor(t, f))
	if err != nil || !vr.Verified {
		t.Errorf("verify = %+v, %v", vr, err)
	}

	// With its id in the file, there is nothing left to do.
	f.Aliases[1].ID = l.ID
	if p := plan(t, s, f, defaults); p.Changes || len(p.Findings) != 0 {
		t.Errorf("after adding the id: changes %v, findings %q", p.Changes, findingCodes(p.Findings))
	}
}

// reviewedFor is the plan of f against a fresh world: what was reviewed
// before an apply in that world.
func reviewedFor(t *testing.T, f *ncf.File) *ncf.Plan {
	t.Helper()
	return plan(t, world(), f, defaults)
}

// A failed activation rolls back block-v4, and leaves block-new: it has no
// version to go back to, and no rule uses it. The error says so. The next
// plan adopts it, warning that the file should name its id.
func TestApplyLeavesACreatedAliasWhenAnActivationFails(t *testing.T) {
	s := world()
	s.ActivateFails = map[int64]error{101: apperr.New(apperr.Upstream, "injected")}
	f := newAliasFile()
	_, err := apply(t, s, f, nil)
	l, created := liveByName(s, "block-new")
	if err == nil || !created || !strings.Contains(err.Error(), fmt.Sprintf("created block-new (id %d), which stays", l.ID)) {
		t.Fatalf("err = %v, created = %v", err, created)
	}
	if got := s.Live(101); !ncf.SameEntries(got.Entries, []string{"192.0.2.0/25", "198.51.100.7"}) {
		t.Errorf("block-v4 not rolled back: %v", got.Entries)
	}

	s.ActivateFails = nil
	p := plan(t, s, f, defaults)
	if got := findingCodes(p.Findings); !slices.Equal(got, []string{"warning alias_created_add_id block-new"}) {
		t.Fatalf("re-plan findings = %q", got)
	}
	if ap := aliasPlan(p, "block-new"); ap.Create || ap.ID != l.ID || ap.Changed() {
		t.Errorf("re-planned block-new = %+v", ap)
	}
	if _, err := apply(t, s, f, nil); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	if s.Count("CreateAlias") != 1 || !ncf.SameEntries(s.Live(101).Entries, []string{"192.0.2.0/25", "198.51.100.9"}) {
		t.Errorf("after the re-run: %d creates, block-v4 %v", s.Count("CreateAlias"), s.Live(101).Entries)
	}
}

// A name already taken by an alias that isn't what the file describes is an
// error: the file would take over an alias it didn't create.
func TestPlanRefusesANameAnotherAliasHas(t *testing.T) {
	tests := []struct {
		name string
		l    ncf.LiveAlias
		es   []string
	}{
		{"other entries", ncf.LiveAlias{Type: "SOURCE", IPVersion: "V4", Editable: true}, []string{"198.51.100.64/27"}},
		{"other type", ncf.LiveAlias{Type: "DIPA", IPVersion: "V4", Editable: true}, []string{"198.51.100.32/27"}},
		{"other IP version", ncf.LiveAlias{Type: "SOURCE", IPVersion: "V6", Editable: true}, []string{"198.51.100.32/27"}},
		{"Akamai-managed", ncf.LiveAlias{Type: "SOURCE", IPVersion: "V4"}, []string{"198.51.100.32/27"}},
		{"another account", ncf.LiveAlias{Type: "SOURCE", IPVersion: "V4", Editable: true, AccountID: "B-EXAMPLE"}, []string{"198.51.100.32/27"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := world()
			tt.l.ID, tt.l.Name = 104, "block-new"
			s.Add(tt.l, tt.es...)
			if got := findingCodes(plan(t, s, newAliasFile(), defaults).Findings); !slices.Equal(got, []string{"error alias_exists block-new"}) {
				t.Errorf("findings = %q", got)
			}
		})
	}
}

func TestPlanRefusesACreatePastTheAliasLimit(t *testing.T) {
	s := world()
	s.TypeLimits = map[string]int{"SOURCE": 1} // block-v4 uses it
	if got := findingCodes(plan(t, s, newAliasFile(), defaults).Findings); !slices.Equal(got, []string{"error alias_limit block-new"}) {
		t.Errorf("findings = %q", got)
	}
	s.TypeLimits = map[string]int{"SOURCE": 2}
	if got := findingCodes(plan(t, s, newAliasFile(), defaults).Findings); len(got) != 0 {
		t.Errorf("within the limit: findings = %q", got)
	}
}

// A new alias is checked as an existing one would be: no rule uses it, so
// its role is the file's and the own-space checks run as deny; a new DIPA
// alias's entries must be the account's; prefixes must match its IP version.
func TestPlanChecksANewAliasLikeAnyOther(t *testing.T) {
	analytics := ncf.PlanOptions{MaxRemovals: ncf.DefaultMaxRemovals, LiveOwnSpace: live([]ncf.OwnSpacePrefix{{Prefix: netip.MustParsePrefix("198.51.100.128/26"), Source: "analytics example-a/site"}}, nil)}
	tests := []struct {
		name string
		a    ncf.Alias
		want []string
	}{
		{"allow over own space", ncf.Alias{Type: "SOURCE", IPVersion: "V4", Role: ncf.RoleAllow, Entries: entries("203.0.113.0/28")},
			[]string{"error own_space block-new 203.0.113.0/28"}},
		{"DIPA outside the account", ncf.Alias{Type: "DIPA", IPVersion: "V4", Role: ncf.RoleDestination, Entries: entries("198.51.100.160/27", "192.0.2.200/32")},
			[]string{"error dipa_not_own_space block-new 192.0.2.200/32"}},
		{"wrong family", ncf.Alias{Type: "SOURCE", IPVersion: "V6", Role: ncf.RoleDeny, Entries: entries("198.51.100.32/27")},
			[]string{"error address_family block-new 198.51.100.32/27"}},
		{"GEO on DIPA", ncf.Alias{Type: "DIPA", IPVersion: "V4", Role: ncf.RoleDestination, Entries: entries("GEO::US")},
			[]string{"error entry_type block-new GEO::US"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := desired("192.0.2.0/25", "198.51.100.7")
			tt.a.Name = "block-new"
			f.Aliases = append(f.Aliases, tt.a)
			if got := findingCodes(plan(t, world(), f, analytics).Findings); !slices.Equal(got, tt.want) {
				t.Errorf("findings = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidateNewAliasNeedsAnIPVersion(t *testing.T) {
	f := newAliasFile()
	f.Aliases[1].IPVersion = ""
	if got := findingCodes(checker().Validate(f, nil)); !slices.Equal(got, []string{"error alias_ip_version block-new"}) {
		t.Errorf("findings = %q", got)
	}
	f.Aliases[1].IPVersion = "v4"
	if got := findingCodes(checker().Validate(f, nil)); !slices.Equal(got, []string{"error alias_ip_version block-new"}) {
		t.Errorf("lower case: findings = %q", got)
	}
	// On an existing alias it is optional, and the plan checks it.
	f = desired("192.0.2.0/25", "198.51.100.7")
	f.Aliases[0].IPVersion = "V6"
	if got := findingCodes(plan(t, world(), f, defaults).Findings); !slices.Equal(got, []string{"error alias_mismatch block-v4"}) {
		t.Errorf("existing alias: findings = %q", got)
	}
}

// createFault fails the one CreateAlias ambiguously; landed says whether the
// alias was created anyway, and other whether by someone else (with other
// entries).
type createFault struct {
	*ncftest.Store
	landed, other bool
}

func (c *createFault) CreateAlias(ctx context.Context, n ncf.NewAlias) (ncf.LiveAlias, error) {
	if c.landed {
		if c.other {
			n.Entries = []string{"198.51.100.64/27"}
		}
		if _, err := c.Store.CreateAlias(ctx, n); err != nil {
			return ncf.LiveAlias{}, err
		}
	}
	return ncf.LiveAlias{}, ambiguous
}

func TestApplyAmbiguousAliasCreate(t *testing.T) {
	tests := []struct {
		name          string
		landed, other bool
		kind          apperr.Kind // "" means it succeeds
		says          string
	}{
		{"landed", true, false, "", ""},
		{"lost", false, false, apperr.Upstream, "did not land; safe to re-run"},
		{"someone else's", true, true, apperr.Conflict, "someone else created it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := world()
			f := newAliasFile()
			opts := ncf.ApplyOptions{PlanOptions: defaults, Reviewed: plan(t, s, f, defaults)}
			_, res, err := checker().Apply(context.Background(), s, &createFault{Store: s, landed: tt.landed, other: tt.other}, f, nil, opts)
			switch {
			case tt.kind == "" && err != nil:
				t.Fatalf("err = %v", err)
			case tt.kind != "" && (apperr.KindOf(err) != tt.kind || !strings.Contains(err.Error(), tt.says)):
				t.Fatalf("err = %v (%s), want %s saying %q", err, apperr.KindOf(err), tt.kind, tt.says)
			}
			// Never re-sent; and only this apply's alias is recorded as created.
			if s.Count("CreateAlias") != boolCount(tt.landed) || aliasResult(res, "block-new").AliasCreated != (tt.landed && !tt.other) {
				t.Errorf("creates = %d, result = %+v", s.Count("CreateAlias"), aliasResult(res, "block-new"))
			}
			// Nothing activated unless the create was proven.
			if live := s.Live(101); tt.kind != "" && !ncf.SameEntries(live.Entries, []string{"192.0.2.0/25", "198.51.100.7"}) {
				t.Errorf("block-v4 changed after a failed create: %v", live.Entries)
			}
		})
	}
}

func boolCount(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Another writer takes the name between the plan and the create: nothing is
// created, nothing activated, and it is a conflict.
func TestApplyConflictWhenTheNameIsTakenAfterPlanning(t *testing.T) {
	s := world()
	f := newAliasFile()
	p := plan(t, s, f, defaults)
	// After apply's own fresh plan (which would refuse the file): during
	// phase 1, when block-v4's version is created.
	s.BeforeCreate = func(s *ncftest.Store) {
		s.Add(ncf.LiveAlias{ID: 104, Name: "block-new", Type: "SOURCE", IPVersion: "V4", Editable: true}, "198.51.100.64/27")
	}
	_, _, err := checker().Apply(context.Background(), s, s, f, nil, ncf.ApplyOptions{PlanOptions: defaults, Reviewed: p})
	if apperr.KindOf(err) != apperr.Conflict {
		t.Fatalf("err = %v (%s)", err, apperr.KindOf(err))
	}
	if s.Count("CreateAlias") != 0 || s.Count("Activate") != 0 {
		t.Errorf("calls = %v", s.Calls)
	}
}

// TestApplyFaultAtEveryWriteWithACreate fails each write of an apply that
// changes block-v4 and creates block-new, in each mode, then re-runs a fresh
// plan. The alias is created at most once; block-v4 is all old or all new;
// the re-run converges, adopting the alias if the failed run created it.
func TestApplyFaultAtEveryWriteWithACreate(t *testing.T) {
	for _, mode := range []faultMode{failClean, failLost, failLanded} {
		for at := 1; at <= 4; at++ {
			t.Run(fmt.Sprintf("%s at write %d", mode, at), func(t *testing.T) {
				s := world()
				f := newAliasFile()
				opts := ncf.ApplyOptions{PlanOptions: defaults, Reviewed: plan(t, s, f, defaults)}
				_, _, err := checker().Apply(context.Background(), s, &faultStore{Store: s, failAt: at, mode: mode}, f, nil, opts)
				if err != nil {
					if l := s.Live(101); !ncf.SameEntries(l.Entries, []string{"192.0.2.0/25", "198.51.100.9"}) && !ncf.SameEntries(l.Entries, []string{"192.0.2.0/25", "198.51.100.7"}) {
						t.Errorf("block-v4 is neither old nor new: %v", l.Entries)
					}
				}
				opts.Reviewed = plan(t, s, f, defaults)
				if _, _, err := checker().Apply(context.Background(), s, s, f, nil, opts); err != nil {
					t.Fatalf("re-run after %v: %v", err, err)
				}
				l, ok := liveByName(s, "block-new")
				if !ok || !ncf.SameEntries(l.Entries, []string{"198.51.100.32/27"}) || !ncf.SameEntries(s.Live(101).Entries, []string{"192.0.2.0/25", "198.51.100.9"}) {
					t.Errorf("after the re-run: block-new %+v (%v), block-v4 %v", l, ok, s.Live(101).Entries)
				}
				if n := s.Count("CreateAlias"); n != 1 {
					t.Errorf("the store created the alias %d times; a create must never be repeated", n)
				}
			})
		}
	}
}

// Own space is what the account holds now: an alias the plan creates can't be
// declared own space until it exists.
func TestPlanRefusesANewAliasAsOwnSpace(t *testing.T) {
	f := desired("192.0.2.0/25", "198.51.100.7")
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "dst-new", Type: "DIPA", IPVersion: "V4", Role: ncf.RoleDestination, Entries: entries("203.0.113.8/29")})
	f.OwnSpace.Aliases = append(f.OwnSpace.Aliases, "dst-new")
	p := plan(t, world(), f, defaults)
	i := slices.IndexFunc(p.Findings, func(x ncf.Finding) bool { return x.Code == "own_space_alias" })
	if i < 0 || !strings.Contains(p.Findings[i].Message, "one this plan creates") {
		t.Errorf("findings = %+v", p.Findings)
	}
}

// A created alias that a rule has since started using is adopted with its
// side derived from the rules, not left unverified: the rules are read for
// it although the file gives it no id.
func TestPlanAdoptsACreatedAliasARuleNowUses(t *testing.T) {
	s := world()
	s.Add(ncf.LiveAlias{ID: 104, Name: "block-new", Type: "SOURCE", IPVersion: "V4", Editable: true, AccountID: "A-EXAMPLE"}, "198.51.100.32/27")
	s.UseInRule(104, 3)
	s.Rules = []ncf.ACLRule{{Index: 3, Action: "deny", Source: "SRC::A-EXAMPLE::block-new", Destination: "any"}}
	p := plan(t, s, newAliasFile(), defaults)
	if got := findingCodes(p.Findings); !slices.Equal(got, []string{"warning alias_created_add_id block-new"}) {
		t.Errorf("findings = %q", got)
	}
	if ap := aliasPlan(p, "block-new"); ap.RoleSource != ncf.RoleFromRules || ap.ID != 104 || !p.Checks.DeployedRulesRead {
		t.Errorf("block-new = %+v, rules read %v", ap, p.Checks.DeployedRulesRead)
	}
}
