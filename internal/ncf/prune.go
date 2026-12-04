package ncf

import (
	"slices"

	"github.com/dvmrry/akamai-prolexic/internal/apperr"
)

// PruneRequest removes the expired entries from the desired file.
type PruneRequest struct {
	Aliases []string // the aliases to prune, by name; none means every alias
	Ticket  string   // the ticket authorising the change; required
}

// Pruned is the expired entries a prune took out of one alias, with the
// metadata they had.
type Pruned struct {
	Alias   string  `json:"alias"`
	Entries []Entry `json:"entries"`
}

// Prune is a proposed edit to the desired file removing expired entries:
// the file with them removed, what each alias lost, and the findings that
// decide whether it may be written. The file it was made from is untouched.
type Prune struct {
	File   *File
	Pruned []Pruned // in file order; only aliases that lost entries
	// Findings are a hand-edited file's and the whole pruned file's
	// validation.
	Findings []Finding
}

// Blocked reports whether the prune must not be written: any error, such as
// an alias it would empty. A prune adds nothing, so no warning blocks it.
func (p *Prune) Blocked() bool {
	return slices.ContainsFunc(p.Findings, func(x Finding) bool { return x.Severity == Error })
}

// RemoveExpired proposes removing every entry whose expiry has passed
// (Entry.Expired on c.Today) from req's aliases, or from every alias. It is
// how an expiry takes effect: plan only warns about one, because a plan
// that dropped it would leave live and the reviewed file apart. raw is the
// file as read: a hand-edited file blocks the prune.
func (c *Checker) RemoveExpired(f *File, raw []byte, req PruneRequest) (*Prune, error) {
	if err := oneLine(field{"ticket", req.Ticket}); err != nil {
		return nil, err
	}
	for _, name := range req.Aliases {
		if !slices.ContainsFunc(f.Aliases, func(a Alias) bool { return a.Name == name }) {
			return nil, apperr.New(apperr.Validation, "no alias %q in the desired file", name)
		}
	}
	g := *f
	g.Aliases = slices.Clone(f.Aliases)
	p := &Prune{File: &g, Pruned: []Pruned{}, Findings: handEdited(raw)}
	for i := range g.Aliases {
		a := &g.Aliases[i]
		if len(req.Aliases) > 0 && !slices.Contains(req.Aliases, a.Name) {
			continue
		}
		keep, gone := []Entry{}, []Entry{}
		for _, e := range a.Entries {
			if e.Expired(c.Today) {
				gone = append(gone, e)
			} else {
				keep = append(keep, e)
			}
		}
		if len(gone) == 0 {
			continue
		}
		a.Entries = keep
		p.Pruned = append(p.Pruned, Pruned{Alias: a.Name, Entries: gone})
	}
	p.Findings = append(p.Findings, c.Validate(&g, nil)...)
	return p, nil
}
