package ncf

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dvmrry/akamai-prolexic/internal/textsafe"
)

// Severity of a finding: errors block, warnings print.
type Severity string

const (
	Error   Severity = "error"
	Warning Severity = "warning"
)

// Finding is one validation result.
type Finding struct {
	Severity Severity `json:"severity" enum:"error,warning"`
	Code     string   `json:"code" doc:"Stable machine-readable reason, e.g. bogon, own_space, host_bits."`
	Alias    string   `json:"alias,omitempty"`
	Entry    string   `json:"entry,omitempty"`
	Message  string   `json:"message"`
}

// HasErrors reports whether any finding blocks.
func HasErrors(fs []Finding) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Severity == Error })
}

// Bogons is the default list of prefixes no entry may overlap: RFC 1918,
// loopback, link-local, multicast, CGNAT, default routes, documentation
// ranges, and their IPv6 counterparts.
var Bogons = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.2.0/24", "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "2001:db8::/32", "3fff::/20", "fc00::/7", "fe80::/10", "ff00::/8",
)

// DocumentationRanges are the bogons synthetic fixtures use. Tests drop them
// from the bogon list; nothing else should.
var DocumentationRanges = mustPrefixes("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20")

// ASNRange is a range of AS numbers, First to Last inclusive, and its
// reserved use.
type ASNRange struct {
	First, Last uint32
	Use         string
}

// ReservedASNs is the default list of AS numbers no entry may name: the IANA
// special-purpose ranges. None originates traffic on the internet, so an
// entry naming one matches nothing, and NCF refused a documentation one live
// (400 INVALID_ASN). An unallocated public AS number isn't
// listed: whether NCF takes one is its call. AS 0 isn't an entry at all
// (ParseAuthored refuses it).
var ReservedASNs = []ASNRange{
	{23456, 23456, "AS_TRANS"},
	{64496, 64511, "documentation"},
	{64512, 65534, "private use"},
	{65535, 65535, "the last 16-bit number"},
	{65536, 65551, "documentation"},
	{4200000000, 4294967294, "private use"},
	{4294967295, 4294967295, "the last 32-bit number"},
}

// DocumentationASNs are the reserved AS numbers synthetic fixtures use.
// Tests drop them from the reserved list, as they drop DocumentationRanges
// from the bogons; nothing else should.
var DocumentationASNs = []ASNRange{{64496, 64511, "documentation"}, {65536, 65551, "documentation"}}

// Checker runs the checks. The zero value is not usable; use NewChecker.
type Checker struct {
	Bogons       []netip.Prefix
	ReservedASNs []ASNRange
	Today        time.Time
}

// NewChecker uses the default bogons and reserved AS numbers, and today's
// date.
func NewChecker(now time.Time) *Checker {
	return &Checker{Bogons: Bogons, ReservedASNs: ReservedASNs, Today: dateOf(now)}
}

var aliasName = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,49}$`)

var aliasTypes = []string{"SOURCE", "BIG", "DIPA"}

// countLimits are the entry-count bounds per alias type. They depend only on
// the type, which the file states, so they are checked offline: validate,
// add and remove catch them before any read.
var countLimits = map[string][2]int{
	"SOURCE": {1, 50},
	"DIPA":   {1, 50},
	"BIG":    {51, 19999},
}

// geoASNTypes are the alias types that accept GEO:: and ASN:: entries.
// Source-side types only, per techdocs: SOURCE and BIG; DIPA holds
// destination IPs. Like the count limits, it depends only on the type the
// file states, so it is checked offline.
var geoASNTypes = []string{"SOURCE", "BIG"}

// Validate runs the offline checks: no credentials, no network. raw, when
// non-nil, is the file as read; it must be byte-identical to the canonical
// form.
func (c *Checker) Validate(f *File, raw []byte) []Finding {
	out := []Finding{} // [] in JSON, never null
	add := func(sev Severity, code, alias, entry, format string, args ...any) {
		out = append(out, Finding{sev, code, alias, entry, fmt.Sprintf(format, args...)})
	}

	if f.Schema != DesiredSchemaID {
		add(Error, "schema", "", "", "schema is %q, want %q", f.Schema, DesiredSchemaID)
	}
	if f.AccountID == "" {
		add(Error, "account_id", "", "", "accountId is required")
	}
	invisibleFindings(f, add)

	var own []netip.Prefix
	for _, s := range f.OwnSpace.Prefixes {
		v, err := ParseAuthored(s)
		if err != nil || v.Kind() != KindPrefix {
			add(Error, "own_space_prefix", "", s, "ownSpace prefix: %v", errOr(err, "not a prefix"))
			continue
		}
		own = append(own, v.Prefix())
	}

	names, ids := map[string]bool{}, map[int64]bool{}
	for _, a := range f.Aliases {
		if !aliasName.MatchString(a.Name) {
			add(Error, "alias_name", a.Name, "", "alias name must be 3–50 lower-case letters, digits, dashes or underscores, starting with a letter")
		}
		if names[a.Name] {
			add(Error, "duplicate_alias", a.Name, "", "alias %q appears more than once", a.Name)
		}
		names[a.Name] = true
		switch {
		case a.ID < 0:
			add(Error, "alias_id", a.Name, "", "alias id must be positive, or absent for an alias to create")
		case a.ID > 0 && ids[a.ID]:
			add(Error, "duplicate_alias", a.Name, "", "alias id %d appears more than once", a.ID)
		case a.ID == 0 && a.IPVersion == "":
			// The create needs it, and GEO:: or ASN:: entries don't imply one.
			add(Error, "alias_ip_version", a.Name, "", "an alias to create (no id) needs ipVersion, V4 or V6")
		}
		if a.ID > 0 {
			ids[a.ID] = true
		}
		if a.IPVersion != "" && a.IPVersion != "V4" && a.IPVersion != "V6" {
			add(Error, "alias_ip_version", a.Name, "", "ipVersion must be V4 or V6, not %q", a.IPVersion)
		}
		if !slices.Contains(aliasTypes, a.Type) {
			add(Error, "alias_type", a.Name, "", "type must be SOURCE, BIG or DIPA, not %q", a.Type)
		} else if lim := countLimits[a.Type]; len(a.Entries) < lim[0] || len(a.Entries) > lim[1] {
			if len(a.Entries) == 0 {
				// Live NCF refuses a version with no entries (400 FIELD_REQUIRED),
				// though the spec allows one.
				add(Error, "count_limit", a.Name, "", "an alias can't be emptied: NCF refuses a version with no entries")
			} else {
				add(Error, "count_limit", a.Name, "", "%s aliases hold %d–%d entries; this one would hold %d (if that isn't its type, fix the type)", a.Type, lim[0], lim[1], len(a.Entries))
			}
		}
		if !a.Role.Valid() {
			add(Error, "alias_role", a.Name, "", "role must be deny, allow or destination, not %q", a.Role)
		}
		out = append(out, c.validateEntries(a, own)...)
	}

	if raw != nil {
		if canon, err := Canonical(f); err == nil && !bytes.Equal(raw, canon) {
			add(Error, "not_canonical", "", "", "the file is not in canonical form; it is machine-owned: change it with add, remove or export, or run fmt")
		}
	}
	return out
}

// invisibleFindings reports every string in the file holding a character that
// doesn't show (textsafe.Invisible): a copy-paste carries them in, and a
// reviewer would approve what they can't see. Other checks may fail on the
// same string, but their messages look wrong without saying why.
func invisibleFindings(f *File, add func(sev Severity, code, alias, entry, format string, args ...any)) {
	check := func(alias, entry, field, s string) {
		if r, at, ok := textsafe.Find(s); ok {
			add(Error, "invisible_character", alias, entry, "%s holds an invisible character, U+%04X at byte %d: retype it rather than paste it", field, r, at)
		} else if at := strings.IndexAny(s, "\n\t"); at >= 0 {
			// textsafe lets these through for files of lines; every field here
			// is one line, and a line break in one can forge output after it
			// (a CI logging command in a ticket).
			add(Error, "control_character", alias, entry, "%s holds a line break or tab, U+%04X at byte %d: every field is one line", field, s[at], at)
		}
	}
	check("", "", "$schema", f.JSONSchema)
	check("", "", "schema", f.Schema)
	check("", "", "accountId", f.AccountID)
	for _, s := range f.OwnSpace.Prefixes {
		check("", s, "ownSpace prefix", s)
	}
	for _, s := range f.OwnSpace.Aliases {
		check(s, "", "ownSpace alias", s)
	}
	for _, a := range f.Aliases {
		check(a.Name, "", "alias name", a.Name)
		check(a.Name, "", "alias type", a.Type)
		check(a.Name, "", "alias role", string(a.Role))
		check(a.Name, "", "alias ipVersion", a.IPVersion)
		for _, e := range a.Entries {
			for _, fld := range []struct{ name, val string }{
				{"cidr", e.CIDR}, {"ticket", e.Ticket}, {"reason", e.Reason}, {"added", e.Added}, {"expires", e.Expires},
			} {
				check(a.Name, e.CIDR, fld.name, fld.val)
			}
		}
	}
}

func (c *Checker) validateEntries(a Alias, own []netip.Prefix) []Finding {
	var out []Finding
	add := func(sev Severity, code, entry, format string, args ...any) {
		out = append(out, Finding{sev, code, a.Name, entry, fmt.Sprintf(format, args...)})
	}
	seen := map[string]bool{}
	var prefixes []netip.Prefix
	for _, e := range a.Entries {
		v, err := ParseAuthored(e.CIDR)
		if err != nil {
			add(Error, "entry", e.CIDR, "%v", err)
			continue
		}
		key := v.String()
		if seen[key] {
			add(Error, "duplicate_entry", key, "%s appears more than once", key)
			continue
		}
		seen[key] = true
		for _, field := range []struct{ name, val string }{{"added", e.Added}, {"expires", e.Expires}} {
			if field.val == "" {
				continue
			}
			if _, err := ParseDate(field.val); err != nil {
				add(Error, "metadata_date", key, "%s %q is not YYYY-MM-DD", field.name, field.val)
			}
		}
		if e.Expires != "" {
			if d, err := ParseDate(e.Expires); err == nil && d.Before(c.Today) {
				add(Warning, "expired", key, "expired on %s", e.Expires)
			}
		}
		if v.Kind() != KindPrefix && !slices.Contains(geoASNTypes, a.Type) {
			add(Error, "entry_type", key, "%s alias %s can't hold GEO:: or ASN:: entries", a.Type, a.Name)
		}
		if v.Kind() == KindASN {
			if i := slices.IndexFunc(c.ReservedASNs, func(r ASNRange) bool { return r.First <= v.ASN() && v.ASN() <= r.Last }); i >= 0 {
				r, use := c.ReservedASNs[i], c.ReservedASNs[i].Use
				if r.First != r.Last {
					use = fmt.Sprintf("%s, %d–%d", r.Use, r.First, r.Last)
				}
				add(Error, "asn_reserved", key, "AS%d is reserved (%s): it never originates internet traffic, so no rule can match it", v.ASN(), use)
			}
		}
		if v.Kind() != KindPrefix {
			continue
		}
		p := v.Prefix()
		if i := slices.IndexFunc(c.Bogons, p.Overlaps); i >= 0 {
			add(Error, "bogon", key, "%s overlaps the bogon range %s", key, c.Bogons[i])
			continue // a bogon would only add noise to the checks below
		}
		if a.DenySide() {
			for _, o := range own {
				if p.Overlaps(o) {
					add(Error, "own_space", key, "deny entry %s overlaps own space %s (static list)", key, o)
				}
			}
		}
		prefixes = append(prefixes, p)
	}
	// A prefix is contained when one of its strict supernets is also an entry:
	// at most 128 set lookups each, so BIG aliases stay linear.
	set := make(map[netip.Prefix]bool, len(prefixes))
	for _, p := range prefixes {
		set[p] = true
	}
	for _, p := range prefixes {
		for bits := p.Bits() - 1; bits >= 0; bits-- {
			if q := netip.PrefixFrom(p.Addr(), bits).Masked(); set[q] {
				add(Warning, "contained", p.String(), "%s is already covered by %s", p, q)
				break
			}
		}
	}
	return out
}

func dateOf(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func errOr(err error, s string) string {
	if err != nil {
		return err.Error()
	}
	return s
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}
