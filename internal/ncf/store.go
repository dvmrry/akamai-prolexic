package ncf

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
)

// LiveAlias is an alias as the API reports it.
type LiveAlias struct {
	ID        int64
	Name      string
	Type      string // SOURCE, BIG or DIPA
	IPVersion string // V4 or V6
	Editable  bool   // isCustomerEditable; false means Akamai-managed
	AccountID string

	// ActiveVersion is the plan-time conflict token. ProdVersion is the
	// version production carries. Version ids are opaque strings (live
	// NCF v2 uses ids like "V1"); both are empty when the API doesn't
	// expose versions. The API states no per-alias version limit (but see
	// the footnote in docs/design.md, Checks).
	ActiveVersion string
	ProdVersion   string
	// ProdRules are the indexes of the deployed ACL rules that reference the
	// alias (prodVersion.aclRuleIndexes); empty when no deployed rule does.
	ProdRules []int

	EntriesCount int
	// Entries is nil unless fetched with GetAlias. Never fetch them for an
	// Akamai-managed alias.
	Entries []string
}

// AliasVersion is one version of an alias.
type AliasVersion struct {
	Version string
	Active  bool   // the alias's active version
	Comment string // the version's note (apply writes "prolexic apply <digest>")
	Source  string // the version it was derived from
	// EntriesCount is how many entries the version list says the version
	// holds, as stored (not normalised); -1 when it doesn't say. Only
	// ListVersions sets it.
	EntriesCount int
	// Entries is nil unless fetched with GetVersion.
	Entries []string
}

// ErrDuplicateVersion is the refusal of a version whose entries match an
// existing version's, active or not: live NCF answers 409
// DUPLICATE_ALIAS_VERSION and creates nothing. Apply then activates that
// version instead.
var ErrDuplicateVersion = errors.New("NCF refuses a version whose entries match an existing version's")

// Deployment is the account's ACL deployment state.
type Deployment struct {
	Version       int    // the ACL version in production; 0 if none
	State         string // the production ruleset's state, or FAILED when nothing is in production
	FailedRules   int    // production rules that failed to install; non-zero is a partial failure
	Processing    bool   // a version is being staged
	FailedVersion int    // the newest FAILED ruleset; 0 if none
}

// Failure says why the deployment is not healthy, or "" when it is. A
// FAILED ruleset at or after the production version is a failure even when
// it reports no failed rules; an older one is history.
func (d Deployment) Failure() string {
	switch {
	case d.FailedRules > 0:
		return fmt.Sprintf("production ACL version %d reports %d failed rules", d.Version, d.FailedRules)
	case d.FailedVersion != 0 && d.FailedVersion >= d.Version:
		return fmt.Sprintf("ACL version %d FAILED to deploy (production is %d)", d.FailedVersion, d.Version)
	}
	return ""
}

// ACLRule is one rule of the deployed ACL version, as far as deriving an
// alias's side needs it. Source and Destination are the parsed addresses,
// which name an alias bare ("block-v4") or qualified ("SRC::<account>::block-v4").
type ACLRule struct {
	// IPVersion is "V4" or "V6" ("" when unknown): indexes count from 1 per
	// IP version, so it is part of the rule's identity.
	IPVersion   string
	Index       int
	Action      string
	Source      string
	Destination string
	// Text is the rule as written (aclText). A rule with no parsed form has
	// only its index and text: prolexic can't read its side, but can see
	// whether it names an alias.
	Text string
}

// parsed reports whether r has a parsed form.
func (r ACLRule) parsed() bool { return r.Action != "" || r.Source != "" || r.Destination != "" }

// Limit is the account's alias limit for one type.
type Limit struct {
	Type     string
	Limit    int
	Enabled  int
	Disabled int
}

// NewAlias is an alias to create, with its first version's entries.
type NewAlias struct {
	Name      string
	Type      string // SOURCE, BIG or DIPA
	IPVersion string // V4 or V6
	Entries   []string
}

// Store is the NCF API as plan and apply need it. The HTTP adapter maps it
// onto the wire; tests use ncftest.Store.
//
// Contract:
//   - ListAliases never returns entries (EntriesCount only).
//   - CreateVersion creates a version holding exactly entries, derived from
//     alias.ActiveVersion, with comment as its audit note. It asks for an
//     inactive version; a BIG alias takes a multipart upload, which may
//     activate on arrival, and the returned Active says so. It is never
//     retried: on an ambiguous failure the caller lists versions to prove
//     the outcome. Entries matching an existing version's (active or not)
//     are refused with an error that errors.Is ErrDuplicateVersion, and
//     nothing is created.
//   - CreateAlias creates an alias whose first version holds exactly
//     entries, active on arrival (the API has no inactive create). No rule
//     uses a new alias, so it has no production version and carries no
//     traffic. It returns the alias's list row. It is never retried: on an
//     ambiguous failure the caller lists aliases, by name (names are unique
//     in an account). A name the account already has is refused (409
//     ALREADY_EXISTS, a conflict) and nothing is created.
//   - Activate makes version the alias's active version; production follows
//     after a deployment window (ProdVersion).
//   - A method the API can't serve returns an apperr.NotFound error that says
//     so ("unsupported").
type Store interface {
	ListAliases(ctx context.Context) ([]LiveAlias, error)
	GetAlias(ctx context.Context, id int64) (LiveAlias, error)
	ListVersions(ctx context.Context, id int64) ([]AliasVersion, error)
	GetVersion(ctx context.Context, id int64, version string) (AliasVersion, error)
	CreateVersion(ctx context.Context, alias LiveAlias, entries []string, comment string) (AliasVersion, error)
	CreateAlias(ctx context.Context, a NewAlias) (LiveAlias, error)
	Activate(ctx context.Context, id int64, version string) error
	Deployment(ctx context.Context) (Deployment, error)
	Limits(ctx context.Context) ([]Limit, error)
	// DeployedRules returns the rules of the ACL version in production, or
	// none when nothing is deployed.
	DeployedRules(ctx context.Context) ([]ACLRule, error)
}

// OwnSpacePrefix is one own-space prefix and where it came from.
type OwnSpacePrefix struct {
	Prefix netip.Prefix
	Source string // "static", "alias <name>", "analytics <customer>/<site>"
}

// OwnASN is one of our own AS numbers and where it came from.
type OwnASN struct {
	ASN    uint32
	Source string // "analytics <customer>/<data center>"
}

// LiveOwnSpace is the port for the account's own space as the APIs report
// it, beyond the desired file's static prefixes and own-space aliases: the
// protected prefixes and our own AS numbers (Prolexic Analytics). A plan calls
// it once. ncfanalytics implements it.
type LiveOwnSpace interface {
	OwnSpace(ctx context.Context) (LiveOwnSpaceResult, error)
}

// LiveOwnSpaceResult is what a LiveOwnSpace reports. Findings say where the
// view is incomplete, and the plan reports them: a warning where the gap is
// "unknown" (a customer name with no protected prefixes, or no BGP
// sessions), an error where own space is known to exist but can't be
// checked against (a subnet that isn't a prefix).
type LiveOwnSpaceResult struct {
	Prefixes []OwnSpacePrefix
	ASNs     []OwnASN
	Findings []Finding
}

// LiveOwnSpaceFunc adapts a function to LiveOwnSpace.
type LiveOwnSpaceFunc func(ctx context.Context) (LiveOwnSpaceResult, error)

func (f LiveOwnSpaceFunc) OwnSpace(ctx context.Context) (LiveOwnSpaceResult, error) { return f(ctx) }
