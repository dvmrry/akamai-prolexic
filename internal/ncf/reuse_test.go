package ncf_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dvmrry/akamai-prolexic/internal/apperr"
	"github.com/dvmrry/akamai-prolexic/internal/ncf"
	"github.com/dvmrry/akamai-prolexic/internal/ncf/ncftest"
)

// Live NCF refuses a version whose entries match an existing version's
// (409 DUPLICATE_ALIAS_VERSION), so returning to an earlier entry set must
// activate that version: a revert would otherwise never apply.

func TestPlanReusesAVersionThatHoldsTheDesiredEntries(t *testing.T) {
	s := world()
	s.ActivateNow(101, "192.0.2.0/25") // V2 active; V1 holds the original set
	p := plan(t, s, desired("192.0.2.0/25", "198.51.100.7"), defaults)
	if a := p.Aliases[0]; a.Reuse != "V1" || !a.Changed() || len(a.Add) != 1 {
		t.Errorf("alias plan = %+v; want reuse V1 with the diff still shown", a)
	}
}

func TestPlanCreatesWhenNoVersionMatches(t *testing.T) {
	s := world()
	p := plan(t, s, desired("192.0.2.0/25"), defaults)
	if p.Aliases[0].Reuse != "" {
		t.Errorf("reuse = %q, want none", p.Aliases[0].Reuse)
	}
	// Absent, not empty: a plan without it still matches the v0.1.1 schema.
	if b, _ := json.Marshal(p.Aliases[0]); strings.Contains(string(b), `"reuse"`) {
		t.Errorf("plan alias = %s; want no reuse key", b)
	}
}

func TestPlanReadsOnlyVersionsWhoseCountCanMatch(t *testing.T) {
	s := world()
	s.AddVersion(101, "192.0.2.0/25", "198.51.100.7", "198.51.100.9")
	s.AddVersion(101, "192.0.2.0/26")
	s.AddVersion(101, "192.0.2.0/24", "198.51.100.9")
	s.ActivateNow(101, "192.0.2.0/25")
	before := s.Count("GetVersion")
	p := plan(t, s, desired("192.0.2.0/24", "198.51.100.9"), defaults)
	// Both aliases' active versions (block-v4 and the own-space alias), then
	// V1 and V2 (two and three entries: three may be two spelled twice) and
	// V4; V3 lists one entry, fewer than the two desired, so it can't match.
	if got := s.Count("GetVersion") - before; p.Aliases[0].Reuse != "V4" || got != 5 {
		t.Errorf("reuse = %q after %d version reads; want V4 after 5", p.Aliases[0].Reuse, got)
	}
}

// The digest pins the outcome, not the mechanism: a retry with the reviewed
// plan must still apply after its own first attempt left a matching version.
func TestPlanDigestIgnoresReuse(t *testing.T) {
	s := world()
	f := desired("192.0.2.0/25")
	before := plan(t, s, f, defaults)
	s.AddVersion(101, "192.0.2.0/25")
	after := plan(t, s, f, defaults)
	if after.Aliases[0].Reuse == "" || before.Digest != after.Digest {
		t.Errorf("reuse %q, digests %s / %s; want a reuse and the same digest", after.Aliases[0].Reuse, before.Digest, after.Digest)
	}
}

func TestApplyRevertReactivatesTheEarlierVersion(t *testing.T) {
	s := world()
	if _, err := apply(t, s, desired("192.0.2.0/25"), nil); err != nil {
		t.Fatal(err)
	}
	res, err := apply(t, s, desired("192.0.2.0/25", "198.51.100.7"), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := res.Aliases[0]
	if a.Status != ncf.StatusDeployed || a.Version != "V1" || !a.Reused || a.FromVersion != "V2" {
		t.Errorf("result = %+v; want V1 reused and deployed", a)
	}
	if live := s.Live(101); live.ActiveVersion != "V1" || live.ProdVersion != "V1" {
		t.Errorf("live = %+v", live)
	}
	if s.Count("CreateVersion") != 1 {
		t.Errorf("creates = %d, want only the first apply's", s.Count("CreateVersion"))
	}
}

// twoAliases is world plus a second deny-side SOURCE alias in the file.
func twoAliases(s *ncftest.Store, a, b []string) *ncf.File {
	s.Add(ncf.LiveAlias{ID: 103, Name: "block-v4-b", Type: "SOURCE", IPVersion: "V4", Editable: true, AccountID: "A-EXAMPLE"}, "198.51.100.64/27")
	f := desired(a...)
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "block-v4-b", ID: 103, Type: "SOURCE", Role: ncf.RoleDeny, Entries: entries(b...)})
	return f
}

// A failed multi-alias apply leaves the aliases created before the failure
// with inactive versions. A fixed file has another digest, so those
// versions carry another apply's comment; they are re-used all the same.
func TestApplyAfterAFailedApplyWithAnotherFileReusesItsVersions(t *testing.T) {
	s := world()
	f := twoAliases(s, []string{"192.0.2.0/25"}, []string{"198.51.100.64/28"})
	s.ActivateFails = map[int64]error{103: apperr.New(apperr.Upstream, "HTTP 400: try later")}
	if _, err := apply(t, s, f, nil); err == nil {
		t.Fatal("first attempt succeeded")
	}
	s.ActivateFails = nil
	// The fix changes only the second alias; the first keeps its set.
	f.Aliases[1].Entries = entries("198.51.100.64/29")
	res, err := apply(t, s, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a := res.Aliases[0]; a.Name != "block-v4" || a.Version != "V2" || !a.Reused || a.Status != ncf.StatusDeployed {
		t.Errorf("block-v4 = %+v; want its V2 reused", a)
	}
	if s.Count("CreateVersion") != 3 {
		t.Errorf("creates = %d; want 2 on the first attempt and 1 (block-v4-b) on the second", s.Count("CreateVersion"))
	}
}

func TestApplyRetryWithTheReviewedPlanReusesItsVersion(t *testing.T) {
	s := world()
	f := desired("192.0.2.0/25")
	reviewed := plan(t, s, f, defaults)
	s.ActivateFails = map[int64]error{101: apperr.New(apperr.Upstream, "HTTP 400: try later")}
	if _, err := apply(t, s, f, func(o *ncf.ApplyOptions) { o.Reviewed = reviewed }); err == nil {
		t.Fatal("first attempt succeeded")
	}
	s.ActivateFails = nil
	res, err := apply(t, s, f, func(o *ncf.ApplyOptions) { o.Reviewed = reviewed })
	if err != nil || res.Aliases[0].Version != "V2" || !res.Aliases[0].Reused || s.Count("CreateVersion") != 1 {
		t.Errorf("err = %v, result = %+v, creates = %d", err, res.Aliases[0], s.Count("CreateVersion"))
	}
}

// A version stored with two spellings of one entry lists more entries than
// the desired set holds. The plan must still show the reuse the reviewer is
// approving, and verify must accept the end state: it is the same set.
func TestReuseOfAVersionStoredWithDuplicateSpellings(t *testing.T) {
	s := world()
	v := s.AddVersion(101, "192.0.2.0/25", "198.51.100.9", "198.51.100.9/32")
	f := desired("192.0.2.0/25", "198.51.100.9")
	p := plan(t, s, f, defaults)
	if p.Aliases[0].Reuse != v {
		t.Errorf("plan reuse = %q, want %s: the reviewed plan must show what apply will do", p.Aliases[0].Reuse, v)
	}
	res, err := apply(t, s, f, func(o *ncf.ApplyOptions) { o.Reviewed = p })
	if err != nil {
		t.Fatal(err)
	}
	if a := res.Aliases[0]; a.Version != v || !a.Reused || a.Status != ncf.StatusDeployed {
		t.Errorf("result = %+v; want %s reused", a, v)
	}
	vr, err := ncf.Verify(context.Background(), s, p)
	if err != nil || !vr.Verified {
		t.Errorf("verify = %+v, err = %v; the live set is the desired set", vr, err)
	}
}

// A matching version that appears between apply's re-plan and its create.
func TestApplyReusesAVersionCreatedDuringTheApply(t *testing.T) {
	s := world()
	var v string
	s.BeforeCreate = func(s *ncftest.Store) {
		if v == "" {
			v = s.AddVersion(101, "192.0.2.0/25")
		}
	}
	res, err := apply(t, s, desired("192.0.2.0/25"), nil)
	if err != nil || res.Aliases[0].Version != v || !res.Aliases[0].Reused {
		t.Errorf("err = %v, result = %+v; want %s reused", err, res.Aliases[0], v)
	}
}

func TestApplyDuplicateWithNoMatchingVersionFails(t *testing.T) {
	s := world()
	s.CreateErr = ncftest.Duplicate(101, "V9")
	res, err := apply(t, s, desired("192.0.2.0/25"), nil)
	if !errors.Is(err, ncf.ErrDuplicateVersion) || apperr.KindOf(err) != apperr.Validation {
		t.Fatalf("err = %v (%s)", err, apperr.KindOf(err))
	}
	if a := res.Aliases[0]; a.Status != ncf.StatusFailed || a.Version != "" || s.Count("Activate") != 0 {
		t.Errorf("result = %+v, calls %v", a, s.Calls)
	}
}

// A version the plan chose that no longer holds the entries is refused, not
// activated: nothing is created either.
func TestApplyRefusesAReusedVersionThatChanged(t *testing.T) {
	s := world()
	s.AddVersion(101, "192.0.2.0/25")
	calls := 0
	read := &versionHook{Store: s, rewrite: func(v ncf.AliasVersion) ncf.AliasVersion {
		if v.Version == "V2" {
			if calls++; calls > 2 { // the plans read it; apply's re-read sees it changed
				v.Entries = []string{"192.0.2.0/26"}
			}
		}
		return v
	}}
	_, res, err := checker().Apply(context.Background(), read, s, desired("192.0.2.0/25"), nil, ncf.ApplyOptions{
		PlanOptions: defaults, Reviewed: plan(t, read, desired("192.0.2.0/25"), defaults),
		Now: time.Now, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "no longer holds") || s.Count("CreateVersion") != 0 || s.Count("Activate") != 0 {
		t.Errorf("err = %v, result = %+v, calls %v", err, res, s.Calls)
	}
}

type versionHook struct {
	*ncftest.Store
	rewrite func(ncf.AliasVersion) ncf.AliasVersion
}

func (h *versionHook) GetVersion(ctx context.Context, id int64, v string) (ncf.AliasVersion, error) {
	got, err := h.Store.GetVersion(ctx, id, v)
	return h.rewrite(got), err
}

// A reused BIG version isn't uploaded, so it doesn't go live on arrival: it
// activates in phase 2 with the rest, and rolls back like any other.
func TestApplyReusedBIGVersionActivatesInPhaseTwo(t *testing.T) {
	s := world()
	s.BigActivates = true
	big := make([]string, 51)
	for i := range big {
		big[i] = fmt.Sprintf("192.0.2.%d/32", i)
	}
	s.Add(ncf.LiveAlias{ID: 104, Name: "big-block", Type: "BIG", IPVersion: "V4", Editable: true, AccountID: "A-EXAMPLE"}, big...)
	more := append([]string{"192.0.2.200/32"}, big...)
	s.ActivateNow(104, more...) // V2 active; V1 holds big
	f := desired("192.0.2.0/25", "198.51.100.7")
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "big-block", ID: 104, Type: "BIG", Role: ncf.RoleDeny, Entries: entries(big...)})
	// The SOURCE alias is unchanged; make the BIG one's activation fail so
	// the reuse is seen activating, then rolling back.
	s.ActivateFails = map[int64]error{104: apperr.New(apperr.Upstream, "HTTP 400: try later")}
	res, err := apply(t, s, f, nil)
	if err == nil {
		t.Fatal("apply succeeded")
	}
	var a ncf.AliasApply
	for _, x := range res.Aliases {
		if x.ID == 104 {
			a = x
		}
	}
	if a.Version != "V1" || !a.Reused || a.Status != ncf.StatusFailed || s.Count("CreateVersion") != 0 {
		t.Errorf("big-block = %+v, calls %v", a, s.Calls)
	}
	if live := s.Live(104); live.ActiveVersion != "V2" {
		t.Errorf("active = %s, want V2 left as it was", live.ActiveVersion)
	}
}

// Apply refuses a plan with errors whatever the history holds, so such a
// plan reads none of it: an old version can't turn its findings into an
// upstream error.
func TestPlanWithErrorsReadsNoHistory(t *testing.T) {
	s := world()
	s.AddVersion(101, "192.0.2.0/25")
	s.GetVersionErr = apperr.New(apperr.Upstream, "HTTP 500")
	s.GetVersionFor = func(_ int64, v string) bool { return v == "V2" }
	p := plan(t, s, desired("192.0.2.0/25", "203.0.113.0/24"), defaults) // own space: an error
	if !ncf.HasErrors(p.Findings) || s.Count("ListVersions") != 0 || p.Aliases[0].Reuse != "" {
		t.Errorf("findings %v, version lists %d, reuse %q", findingCodes(p.Findings), s.Count("ListVersions"), p.Aliases[0].Reuse)
	}
}

// An old version the plan can't read is not reusable: it mustn't stop the
// plan. If it does match, NCF refuses the create, and apply's second look,
// which fails on an unreadable version, says so.
func TestPlanSkipsAnUnreadableOldVersion(t *testing.T) {
	s := world()
	s.AddVersion(101, "192.0.2.0/25")
	s.GetVersionErr = apperr.New(apperr.Upstream, "HTTP 500")
	s.GetVersionFor = func(_ int64, v string) bool { return v == "V2" }
	f := desired("192.0.2.0/25")
	if p := plan(t, s, f, defaults); p.Aliases[0].Reuse != "" || ncf.HasErrors(p.Findings) {
		t.Fatalf("reuse %q, findings %v", p.Aliases[0].Reuse, findingCodes(p.Findings))
	}
	_, err := apply(t, s, f, nil)
	if err == nil || !strings.Contains(err.Error(), "refused as a duplicate") || !strings.Contains(err.Error(), "HTTP 500") || s.Count("Activate") != 0 {
		t.Errorf("err = %v, calls %v", err, s.Calls)
	}
}

// Another writer creating and activating the desired set between apply's
// token check and its create: NCF refuses the create as a duplicate of the
// now active version. That is a concurrent writer (exit 8), not a refusal
// to raise with Akamai.
func TestApplyDuplicateOfAVersionActivatedMeanwhileIsAConflict(t *testing.T) {
	s := world()
	s.BeforeCreate = func(s *ncftest.Store) { s.ActivateNow(101, "192.0.2.0/25") }
	_, err := apply(t, s, desired("192.0.2.0/25"), nil)
	if apperr.KindOf(err) != apperr.Conflict || s.Count("Activate") != 0 {
		t.Errorf("err = %v (%s), calls %v", err, apperr.KindOf(err), s.Calls)
	}
}

// countHook lists every version with entriesCount 0, as a wrong live count would.
type countHook struct{ *ncftest.Store }

func (h countHook) ListVersions(ctx context.Context, id int64) ([]ncf.AliasVersion, error) {
	vs, err := h.Store.ListVersions(ctx, id)
	for i := range vs {
		vs[i].EntriesCount = 0
	}
	return vs, err
}

// A wrong listed count hides the matching version from the plan; when NCF
// then refuses the create as a duplicate, apply's second look reads every
// version and finds it.
func TestApplyStrictLookIgnoresListedCounts(t *testing.T) {
	s := world()
	v := s.AddVersion(101, "192.0.2.0/25")
	read := countHook{s}
	f := desired("192.0.2.0/25")
	p := plan(t, read, f, defaults)
	if p.Aliases[0].Reuse != "" {
		t.Fatalf("plan reuse = %q; the hook should hide %s from it", p.Aliases[0].Reuse, v)
	}
	_, res, err := checker().Apply(context.Background(), read, s, f, nil, ncf.ApplyOptions{
		PlanOptions: defaults, Reviewed: p, Now: time.Now, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil || res.Aliases[0].Version != v || !res.Aliases[0].Reused {
		t.Errorf("err = %v, result = %+v; want %s reused", err, res, v)
	}
}
