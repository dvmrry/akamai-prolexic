package ncf

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/dvmrry/akamai-prolexic/internal/apperr"
)

// An alias the desired file gives no id is one to create. Names are unique
// in an account, so the plan finds it by name if it exists already. The
// create activates on arrival (the API has no inactive create), but no
// deployed rule can use an alias that didn't exist when the rules were
// deployed: a new alias carries no traffic until someone writes a rule for
// it. So apply creates aliases once every version is verified and before any
// activation, and a failed apply leaves a created alias in place (its only
// undo would be a delete); the next plan adopts it.

// newAlias resolves an alias the file gives no id. If no live alias has its
// name, the plan creates it: l is the alias as it will be, and isNew is set.
// If one has, holding exactly what the file describes (type, IP version,
// entries), an earlier apply created it, or someone else did the same: the
// plan manages it as that alias, and warns that the file should name its
// id. Anything else is an error, since the file would take over an alias it
// didn't describe. ok is false when a finding stops the alias's plan.
func (c *Checker) newAlias(ctx context.Context, store Store, f *File, a Alias, byName map[string]LiveAlias, dupNames map[string]bool, add func(Severity, string, string, string, string, ...any)) (l LiveAlias, isNew, ok bool, err error) {
	live, exists := byName[a.Name]
	if !exists {
		return LiveAlias{Name: a.Name, Type: a.Type, IPVersion: a.IPVersion, Editable: true, AccountID: f.AccountID}, true, true, nil
	}
	if dupNames[a.Name] {
		add(Error, "alias_exists", a.Name, "", "the file creates %s, but more than one live alias has that name; give the file the id of the one it means", a.Name)
		return LiveAlias{}, false, false, nil
	}
	same := live.Type == a.Type && live.IPVersion == a.IPVersion && live.Editable &&
		(f.AccountID == "" || live.AccountID == "" || live.AccountID == f.AccountID)
	if same {
		full, err := withEntries(ctx, store, live)
		if err != nil {
			return LiveAlias{}, false, false, apperr.Wrap(apperr.KindOf(err), err, "get alias %s", a.Name)
		}
		same = SameEntries(full.Entries, authored(a))
	}
	if !same {
		add(Error, "alias_exists", a.Name, "", "the file creates %s, but alias %d already has that name (%s %s) and doesn't hold what the file describes; to manage it, give the file its id, or else rename this one", a.Name, live.ID, live.Type, live.IPVersion)
		return LiveAlias{}, false, false, nil
	}
	add(Warning, "alias_created_add_id", a.Name, "", "%s exists already as alias %d, holding exactly what the file describes (an earlier apply created it, or someone else did); planned as that alias: add \"id\": %d to the file", a.Name, live.ID, live.ID)
	return live, false, true, nil
}

// authored is a's entries in canonical form (Validate passed them all).
func authored(a Alias) []string {
	out := make([]string, 0, len(a.Entries))
	for _, e := range a.Entries {
		if v, err := ParseAuthored(e.CIDR); err == nil {
			out = append(out, v.String())
		}
	}
	return out
}

// aliasLimits refuses creates past the account's alias limit for their type,
// which NCF refuses (EXCEEDS_ALIAS_LIMIT) only once apply is writing. Only
// enabled aliases count against it: whether disabled ones do isn't known. A
// refused create comes before any activation, so undercounting costs a
// failed apply, while overcounting would block a create NCF accepts.
func aliasLimits(ctx context.Context, store Store, creates map[string][]string, add func(Severity, string, string, string, string, ...any)) {
	limits, err := store.Limits(ctx)
	if err != nil {
		add(Warning, "alias_limit_unchecked", "", "", "the account's alias limits couldn't be read (%v), so the aliases to create weren't checked against them; NCF refuses an alias past its type's limit", err)
		return
	}
	for _, t := range slices.Sorted(maps.Keys(creates)) {
		names := creates[t]
		i := slices.IndexFunc(limits, func(l Limit) bool { return l.Type == t })
		if i < 0 || limits[i].Limit <= 0 {
			add(Warning, "alias_limit_unchecked", names[0], "", "the account reports no %s alias limit, so creating %s wasn't checked against one", t, strings.Join(names, ", "))
			continue
		}
		if l := limits[i]; l.Enabled+len(names) > l.Limit {
			add(Error, "alias_limit", names[0], "", "creating %s would make %d %s aliases; the account's limit is %d, with %d in use", strings.Join(names, ", "), l.Enabled+len(names), t, l.Limit, l.Enabled)
		}
	}
}

// createAliases starts phase 2: it creates each alias the plan creates. A
// failure rolls back what this apply made live (BIG uploads and nothing
// else, since nothing is activated yet), and leaves the aliases already
// created in place.
func (r *applyRun) createAliases(ctx context.Context) error {
	for _, i := range r.todo {
		if !r.plan.Aliases[i].Create {
			continue
		}
		a := &r.res.Aliases[i]
		l, err := createAlias(ctx, r.read, r.write, r.plan.Aliases[i])
		if l.ID != 0 { // it exists, and is this apply's: record it, verified or not
			a.ID, a.Version, a.AliasCreated, a.Status, a.ActivatedAt = l.ID, l.ActiveVersion, true, StatusActive, r.stamp()
		}
		if err != nil {
			return r.failAndRollBack(ctx, i, err)
		}
		r.progress("created_alias", i, "created alias %s (id %d), active on arrival; no rule uses it yet", a.Name, l.ID)
	}
	return nil
}

// createAlias creates ap's alias and proves it holds exactly the desired
// entries. An ambiguous create is never re-sent (invariant 2): the alias
// list proves whether it landed. A returned alias with an id is this
// apply's, even with an error (it landed, and failed verification).
func createAlias(ctx context.Context, read, write Store, ap AliasPlan) (LiveAlias, error) {
	// Another writer may have taken the name since the plan. NCF would refuse
	// the create (ALREADY_EXISTS), but this says why.
	all, err := read.ListAliases(ctx)
	if err != nil {
		return LiveAlias{}, apperr.Wrap(apperr.KindOf(err), err, "re-read the alias list before creating %s", ap.Name)
	}
	if slices.ContainsFunc(all, func(l LiveAlias) bool { return l.Name == ap.Name }) {
		return LiveAlias{}, apperr.New(apperr.Conflict, "an alias named %s was created since the plan; nothing was created; re-plan", ap.Name)
	}
	created, err := write.CreateAlias(ctx, NewAlias{Name: ap.Name, Type: ap.Type, IPVersion: ap.IPVersion, Entries: ap.desired})
	inferred := false
	switch {
	case err == nil:
	case !ambiguous(err):
		return LiveAlias{}, apperr.Wrap(apperr.KindOf(err), err, "create alias %s", ap.Name)
	default:
		if created, err = landedAlias(context.WithoutCancel(ctx), read, ap, err); err != nil {
			return LiveAlias{}, err
		}
		inferred = true
	}
	// The list row carries the active version: verify that it holds exactly
	// the desired entries.
	row, err := listed(ctx, read, created.ID)
	if err == nil {
		var got AliasVersion
		if got, err = read.GetVersion(ctx, row.ID, row.ActiveVersion); err == nil && SameEntries(got.Entries, ap.desired) {
			return row, nil
		}
		if err == nil && inferred {
			// A create carries no marker, so its entries are the only proof
			// that the alias that appeared is this apply's.
			return LiveAlias{}, apperr.New(apperr.Conflict, "create alias %s: unknown whether it landed, and alias %d that appeared by that name holds other entries; someone else created it", ap.Name, row.ID)
		}
	} else {
		row = created
	}
	why := "doesn't hold the desired entries"
	if err != nil {
		why = fmt.Sprintf("couldn't be re-read to verify (%v)", err)
	}
	return row, apperr.New(apperr.Upstream, "alias %s (id %d) was created and %s; no rule uses it, so it carries no traffic; check it by hand", ap.Name, row.ID, why)
}

// landedAlias decides an ambiguous create from the alias list: no alias by
// the name means it didn't land; one of the planned type and IP version
// means it did (verification follows); anything else is another writer's.
func landedAlias(ctx context.Context, read Store, ap AliasPlan, cause error) (LiveAlias, error) {
	all, err := read.ListAliases(ctx)
	if err != nil {
		return LiveAlias{}, apperr.Wrap(apperr.Upstream, cause, "create alias %s: unknown whether it landed, and listing aliases failed (%v); check before re-running", ap.Name, err)
	}
	var found []LiveAlias
	for _, l := range all {
		if l.Name == ap.Name {
			found = append(found, l)
		}
	}
	switch {
	case len(found) == 0:
		return LiveAlias{}, apperr.Wrap(apperr.Upstream, cause, "create alias %s: it did not land; safe to re-run", ap.Name)
	case len(found) > 1 || found[0].Type != ap.Type || found[0].IPVersion != ap.IPVersion:
		return LiveAlias{}, apperr.New(apperr.Conflict, "create alias %s: unknown whether it landed, and the alias by that name isn't the one planned (%s %s); someone else created it", ap.Name, found[0].Type, found[0].IPVersion)
	}
	return found[0], nil
}

// createdNote names the aliases this apply created, for an error: they stay
// whatever else is rolled back.
func (r *applyRun) createdNote() string {
	var names []string
	for _, a := range r.res.Aliases {
		if a.AliasCreated {
			names = append(names, fmt.Sprintf("%s (id %d)", a.Name, a.ID))
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("created %s, which stay%s: no rule uses them, so they carry no traffic; the next plan adopts them, and the file should name their ids", strings.Join(names, ", "), map[bool]string{true: "s", false: ""}[len(names) == 1])
}
