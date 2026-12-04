package cli

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dvmrry/akamai-prolexic/internal/apperr"
	"github.com/dvmrry/akamai-prolexic/internal/ncf"
	"github.com/dvmrry/akamai-prolexic/internal/ops"
)

// ncfEnv is env with a fixed date and the documentation ranges and AS
// numbers allowed, since synthetic fixtures must use them.
func ncfEnv(env Env) Env {
	env.Now = func() time.Time { return time.Date(2026, 10, 14, 9, 0, 0, 0, time.UTC) }
	env.Bogons = slices.DeleteFunc(slices.Clone(ncf.Bogons), func(p netip.Prefix) bool {
		return slices.Contains(ncf.DocumentationRanges, p)
	})
	env.ReservedASNs = slices.DeleteFunc(slices.Clone(ncf.ReservedASNs), func(r ncf.ASNRange) bool { return slices.Contains(ncf.DocumentationASNs, r) })
	return env
}

const desiredFixture = `{
  "schema": "prolexic.desired.v1",
  "accountId": "A-EXAMPLE",
  "ownSpace": {
    "prefixes": [
      "203.0.113.0/24"
    ],
    "aliases": []
  },
  "aliases": [
    {
      "name": "block-v4",
      "id": 101,
      "type": "SOURCE",
      "role": "deny",
      "entries": [
        "192.0.2.0/25",
        "198.51.100.7/32"
      ]
    }
  ]
}
`

func writeDesired(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "desired.json")
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestValidate(t *testing.T) {
	p := writeDesired(t, desiredFixture)
	r := runCLI(t, ncfEnv(Env{}), "validate", "--file", p)
	if r.code != 0 {
		t.Fatalf("exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	if doc := decode[ops.ValidateDoc](t, r.stdout, "prolexic.validate.v1"); !doc.Valid || len(doc.Findings) != 0 {
		t.Errorf("doc = %+v", doc)
	}

	bad := writeDesired(t, strings.Replace(desiredFixture, "198.51.100.7/32", "203.0.113.7/32", 1))
	r = runCLI(t, ncfEnv(Env{}), "validate", "--file", bad)
	doc := decode[ops.ValidateDoc](t, r.stdout, "prolexic.validate.v1")
	if r.code != exitCode(apperr.Validation) || doc.Valid || doc.Findings[0].Code != "own_space" {
		t.Errorf("exit = %d, doc = %+v", r.code, doc)
	}
}

func TestValidateNeedsNoCredentials(t *testing.T) {
	p := writeDesired(t, desiredFixture)
	env := ncfEnv(Env{})
	env.Getenv = func(k string) string {
		if strings.HasPrefix(k, "AKAMAI_") {
			t.Errorf("validate read credential variable $%s", k)
		}
		return ""
	}
	if r := runCLI(t, env, "validate", "--file", p); r.code != 0 {
		t.Errorf("exit = %d: %s", r.code, r.stderr)
	}
}

func TestFmt(t *testing.T) {
	messy := strings.ReplaceAll(desiredFixture, "  ", "\t")
	p := writeDesired(t, messy)
	r := runCLI(t, ncfEnv(Env{}), "fmt", "--file", p, "--check")
	if r.code != exitCode(apperr.Validation) || readFile(t, p) != messy {
		t.Errorf("--check: exit = %d, and it must not write", r.code)
	}
	r = runCLI(t, ncfEnv(Env{}), "fmt", "--file", p)
	if r.code != 0 || readFile(t, p) != desiredFixture {
		t.Errorf("fmt: exit = %d, file:\n%s", r.code, readFile(t, p))
	}
	// Windows has no such modes to keep.
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want the original 0640", st.Mode().Perm())
	}
	if r := runCLI(t, ncfEnv(Env{}), "validate", "--file", p); r.code != 0 {
		t.Errorf("validate after fmt: exit = %d", r.code)
	}
}

func TestFmtAndValidateRefuseDuplicateKeysAndBOM(t *testing.T) {
	dupName := strings.Replace(desiredFixture, `"name": "block-v4",`, `"name": "block-v4", "name": "other",`, 1)
	dupEntries := strings.Replace(desiredFixture, `"role": "deny",`, `"role": "deny", "entries": [],`, 1)
	cases := map[string]string{
		"duplicate name":    dupName,
		"duplicate entries": dupEntries,
		"case-variant role": strings.Replace(desiredFixture, `"role": "deny",`, `"role": "deny", "Role": "allow",`, 1),
		"bom":               "\xEF\xBB\xBF" + desiredFixture,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			p := writeDesired(t, content)
			for _, args := range [][]string{{"fmt", "--check"}, {"fmt"}, {"validate"}} {
				r := runCLI(t, ncfEnv(Env{}), append(args, "--file", p)...)
				if r.code != exitCode(apperr.Validation) {
					t.Errorf("%v: exit = %d, want validation", args, r.code)
				}
				if readFile(t, p) != content {
					t.Fatalf("%v rewrote the file", args)
				}
			}
		})
	}
}

func TestAddWritesOneCanonicalEntry(t *testing.T) {
	p := writeDesired(t, desiredFixture)
	r := runCLI(t, ncfEnv(Env{}), "add", "--file", p, "block-v4", "198.51.100.64/26", "geo::de", "--ticket", "SEC-9", "--reason", "scanning", "--expires", "2027-01-31")
	if r.code != 0 {
		t.Fatalf("exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	doc := decode[ops.ChangeDoc](t, r.stdout, "prolexic.change.v1")
	if !doc.Written || len(doc.Entries) != 2 || doc.Entries[1].CIDR != "GEO::DE" || doc.Entries[0].Added != "2026-10-14" {
		t.Errorf("doc = %+v", doc)
	}
	want := strings.Replace(desiredFixture, `        "198.51.100.7/32"
`, `        "198.51.100.7/32",
        {
          "cidr": "198.51.100.64/26",
          "ticket": "SEC-9",
          "reason": "scanning",
          "added": "2026-10-14",
          "expires": "2027-01-31"
        },
        {
          "cidr": "GEO::DE",
          "ticket": "SEC-9",
          "reason": "scanning",
          "added": "2026-10-14",
          "expires": "2027-01-31"
        }
`, 1)
	if got := readFile(t, p); got != want {
		t.Errorf("file:\n%s", got)
	}
}

func TestAddWritesNothingOnAFinding(t *testing.T) {
	tests := map[string][]string{
		"host bits":                             {"192.0.2.129/24"},
		"own space":                             {"203.0.113.0/25"},
		"already present":                       {"198.51.100.7"},
		"contained (warning on an added entry)": {"192.0.2.0/26"},
		"one bad of two":                        {"198.51.100.200", "10.0.0.0/8"},
	}
	for name, entries := range tests {
		t.Run(name, func(t *testing.T) {
			p := writeDesired(t, desiredFixture)
			args := append([]string{"add", "--file", p, "--ticket", "SEC-9", "--reason", "r", "block-v4"}, entries...)
			r := runCLI(t, ncfEnv(Env{}), args...)
			doc := decode[ops.ChangeDoc](t, r.stdout, "prolexic.change.v1")
			if r.code != exitCode(apperr.Validation) || doc.Written || readFile(t, p) != desiredFixture {
				t.Errorf("exit = %d, doc = %+v", r.code, doc)
			}
		})
	}
}

func TestAddUsage(t *testing.T) {
	p := writeDesired(t, desiredFixture)
	for _, args := range [][]string{
		{"add", "--file", p, "block-v4", "198.51.100.9", "--reason", "r"},  // no ticket
		{"add", "--file", p, "block-v4", "--ticket", "T", "--reason", "r"}, // no entry
		{"add", "--file", p, "block-v4", "198.51.100.9", "--ticket", "T", "--reason", "r", "--expires", "soon"},
		{"add", "--file", p, "block-v4", "198.51.100.9", "--ticket", "", "--reason", "r"},  // blank ticket
		{"add", "--file", p, "block-v4", "198.51.100.9", "--ticket", "T", "--reason", " "}, // blank reason
		{"remove", "--file", p, "block-v4", "198.51.100.7", "--ticket", ""},
	} {
		if r := runCLI(t, ncfEnv(Env{}), args...); r.code != exitCode(apperr.Usage) {
			t.Errorf("%v: exit = %d", args, r.code)
		}
	}
}

func TestRemove(t *testing.T) {
	p := writeDesired(t, desiredFixture)
	r := runCLI(t, ncfEnv(Env{}), "remove", "--file", p, "block-v4", "198.51.100.7", "--ticket", "SEC-10")
	if r.code != 0 {
		t.Fatalf("exit = %d: %s", r.code, r.stderr)
	}
	doc := decode[ops.ChangeDoc](t, r.stdout, "prolexic.change.v1")
	if !doc.Written || doc.Ticket != "SEC-10" || doc.Entries[0].CIDR != "198.51.100.7/32" {
		t.Errorf("doc = %+v", doc)
	}
	if strings.Contains(readFile(t, p), "198.51.100.7") {
		t.Error("entry still in the file")
	}

	r = runCLI(t, ncfEnv(Env{}), "remove", "--file", p, "block-v4", "198.51.100.8", "--ticket", "SEC-10")
	if r.code != exitCode(apperr.Validation) {
		t.Errorf("removing an absent entry: exit = %d", r.code)
	}
}

// prune takes out what has expired (the clock says 2026-10-14), keeps what
// expires today, and with nothing left to take writes nothing and exits 0.
func TestPrune(t *testing.T) {
	expiring := strings.Replace(desiredFixture, `"198.51.100.7/32"`, `{
          "cidr": "198.51.100.7/32",
          "ticket": "SEC-1",
          "expires": "2026-10-13"
        },
        {
          "cidr": "198.51.100.8/32",
          "ticket": "SEC-2",
          "expires": "2026-10-14"
        }`, 1)
	p := writeDesired(t, expiring)
	if r := runCLI(t, ncfEnv(Env{}), "fmt", "--file", p, "--check"); r.code != 0 {
		t.Fatalf("the fixture isn't canonical: %s", r.stderr)
	}
	r := runCLI(t, ncfEnv(Env{}), "prune", "--file", p, "--ticket", "SEC-11")
	if r.code != 0 {
		t.Fatalf("exit = %d: %s", r.code, r.stderr)
	}
	doc := decode[ops.PruneDoc](t, r.stdout, "prolexic.prune.v1")
	if !doc.Written || doc.Ticket != "SEC-11" || doc.Today != "2026-10-14" || len(doc.Aliases) != 1 ||
		doc.Aliases[0].Alias != "block-v4" || len(doc.Aliases[0].Entries) != 1 || doc.Aliases[0].Entries[0].Ticket != "SEC-1" {
		t.Errorf("doc = %+v", doc)
	}
	if got := readFile(t, p); strings.Contains(got, "198.51.100.7") || !strings.Contains(got, "198.51.100.8") {
		t.Errorf("file = %s", got)
	}

	before := readFile(t, p)
	r = runCLI(t, ncfEnv(Env{}), "prune", "--file", p, "--ticket", "SEC-11", "--format", "text")
	if r.code != 0 || !strings.Contains(r.stdout, "nothing has expired") || readFile(t, p) != before {
		t.Errorf("nothing expired: exit = %d, out = %s", r.code, r.stdout)
	}

	r = runCLI(t, ncfEnv(Env{}), "prune", "--file", p, "block-v9", "--ticket", "SEC-11")
	if r.code != exitCode(apperr.Validation) {
		t.Errorf("an unknown alias: exit = %d", r.code)
	}
	// A blank name, as from an unset variable, is a usage error, never every
	// alias.
	r = runCLI(t, ncfEnv(Env{}), "prune", "--file", p, "", "--ticket", "SEC-11")
	if r.code != exitCode(apperr.Usage) {
		t.Errorf("a blank alias: exit = %d", r.code)
	}
}

// ncfAPI is a fake account over NCF v2 and Analytics.
func ncfAPI(t *testing.T) *fakeAPI {
	api, _ := ncfAPIState(t)
	return api
}

// ncfAPIState is ncfAPI, also returning the stateful NCF fake.
func ncfAPIState(t *testing.T) (*fakeAPI, *fakeNCF) {
	api := newFakeAPI(t)
	ncfState := api.ncfV2(
		editableAlias(101, "block-v4", "V4", "192.0.2.0/25", "198.51.100.7"),
		managedAlias(900, "akamai-threats", 200000),
	)
	api.json("GET /prolexic-analytics/v2/customer/names", 200, `{"customerNames":[{"name":"example-a","contractId":"C-EXAMPLE","accountName":"Example","inUse":true},{"name":"example-old","contractId":"C-EXAMPLE","accountName":"Example","inUse":false}]}`)
	api.json("GET /prolexic-analytics/v2/metric-types/example-old", 200, `{"currentContract":"example-old","status":true,
	  "data":{"fbm":{"metrics":{"bandwidth":{"subnets":["192.0.2.192/26"]},"packets":{"subnets":[]}}}}}`)
	api.json("GET /prolexic-analytics/v2/metric-types/example-a", 200, `{"currentContract":"example-a","status":true,
	  "data":{"fbm":{"metrics":{"bandwidth":{"subnets":["198.51.100.128/25"]},"packets":{"subnets":[]}}}}}`)
	// Our routers announce from AS 64500 (a documentation ASN).
	api.json("POST /prolexic-analytics/v2/routed/tunnel/bgp-sessions", 200, `[{"asn":64500,"dataCenter":"DC-A","routerName":"edge-1",
	  "akamaiGreEndpointIpv4":"192.0.2.1","customerGreEndpointIpv4":"198.51.100.1","akamaiBgpPeerIpv4":"192.0.2.5",
	  "customerBgpPeerIpv4":"192.0.2.6","healthIpv4":"UP"}]`)
	return api, ncfState
}

func TestPlanAgainstV2(t *testing.T) {
	api := ncfAPI(t)
	p := writeDesired(t, desiredFixture)
	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p)
	if r.code != 0 {
		t.Fatalf("exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	doc := decode[ops.PlanDoc](t, r.stdout, "prolexic.plan.v1")
	if doc.Changes || !doc.OwnSpaceAnalytics || len(doc.Aliases) != 1 || doc.Aliases[0].Unchanged != 2 || doc.Aliases[0].ActiveVersion != "V1" {
		t.Errorf("doc = %+v", doc)
	}
	for _, c := range api.calls {
		if strings.Contains(c.Path, "/aliases/900") {
			t.Error("plan fetched a managed alias's entries")
		}
	}
}

func TestPlanDriftAndOwnSpaceFromAnalytics(t *testing.T) {
	api := ncfAPI(t)
	p := writeDesired(t, desiredFixture)
	runCLI(t, ncfEnv(Env{}), "add", "--file", p, "block-v4", "198.51.100.9", "--ticket", "T", "--reason", "r")
	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p, "--exit-code")
	doc := decode[ops.PlanDoc](t, r.stdout, "prolexic.plan.v1")
	if r.code != exitCode(apperr.Drift) || !doc.Changes || len(doc.Aliases[0].Add) != 1 || !strings.HasPrefix(doc.Digest, "sha256:") {
		t.Errorf("exit = %d, doc = %+v", r.code, doc)
	}

	runCLI(t, ncfEnv(Env{}), "add", "--file", p, "block-v4", "198.51.100.200", "--ticket", "T", "--reason", "r")
	r = runCLI(t, ncfEnv(api.env()), "plan", "--file", p)
	doc = decode[ops.PlanDoc](t, r.stdout, "prolexic.plan.v1")
	if r.code != exitCode(apperr.Validation) || len(doc.Findings) != 1 || doc.Findings[0].Code != "own_space" ||
		!strings.Contains(doc.Findings[0].Message, "analytics example-a/example-a") {
		t.Errorf("exit = %d, findings = %+v", r.code, doc.Findings)
	}
}

func TestApplyThroughTheCLI(t *testing.T) {
	api, ncfState := ncfAPIState(t)
	p := writeDesired(t, desiredFixture)
	runCLI(t, ncfEnv(Env{}), "add", "--file", p, "block-v4", "198.51.100.9", "--ticket", "T", "--reason", "r")
	saved := filepath.Join(t.TempDir(), "plan.json")
	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p, "--out", saved)
	plan := decode[ops.PlanDoc](t, r.stdout, "prolexic.plan.v1")
	if plan.Aliases[0].ActiveVersion != "V1" {
		t.Fatalf("planned active version = %q", plan.Aliases[0].ActiveVersion)
	}

	env := ncfEnv(api.env())
	read := env.Getenv
	env.Getenv = func(k string) string { // the write section resolves to the same fake
		return read(strings.Replace(k, "AKAMAI_WRITE_", "AKAMAI_", 1))
	}
	r = runCLI(t, env, "apply", "--file", p, "--plan", saved, "--interval", "1ms", "--timeout", "5s")
	if r.code != 0 {
		t.Fatalf("exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	doc := decode[ops.ApplyDoc](t, r.stdout, "prolexic.apply.v1")
	if doc.Result == nil || len(doc.Result.Aliases) != 1 || doc.Result.Aliases[0].Status != ncf.StatusDeployed || doc.Result.Aliases[0].Version != "V2" {
		t.Errorf("result = %+v", doc.Result)
	}
	for _, line := range []string{"prolexic: created and verified block-v4 V2\n", "prolexic: activated block-v4 V2\n", "prolexic: in production: block-v4 V2"} {
		if !strings.Contains(r.stderr, line) {
			t.Errorf("progress lacks %q:\n%s", line, r.stderr)
		}
	}

	ncfState.mu.Lock()
	defer ncfState.mu.Unlock()
	if len(ncfState.Creates) != 1 {
		t.Fatalf("creates = %v", ncfState.Creates)
	}
	if c := ncfState.Creates[0]; c["isActive"] != false || c["sourceVersion"] != "V1" {
		t.Errorf("create body = %v; want isActive false and sourceVersion V1", c)
	}
	if !slices.Equal(ncfState.Activated, []string{"101/V2"}) {
		t.Errorf("activations = %v", ncfState.Activated)
	}
	if a := ncfState.aliases[0]; a.Prod != 2 || a.Active != 2 {
		t.Errorf("alias active %d, prod %d; want both 2", a.Active, a.Prod)
	}
	var writes []string
	for _, c := range api.calls {
		if c.Method != "GET" && !strings.Contains(c.Path, "prolexic-analytics") {
			writes = append(writes, c.Method+" "+c.Path)
		}
	}
	want := []string{
		"POST /network-cloud-firewall/v2/aliases/101/versions",
		"PATCH /network-cloud-firewall/v2/aliases/101/versions/V2/activate",
	}
	if !slices.Equal(writes, want) {
		t.Errorf("writes = %v", writes)
	}
	noManagedFetch(t, api)
}

func TestApplyNeedsWriteCredentials(t *testing.T) {
	api := ncfAPI(t)
	p := writeDesired(t, desiredFixture)
	saved := filepath.Join(t.TempDir(), "plan.json")
	if r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p, "--out", saved); r.code != 0 {
		t.Fatalf("plan: %s", r.stderr)
	}
	r := runCLI(t, ncfEnv(api.env()), "apply", "--file", p, "--plan", saved)
	if r.code != exitCode(apperr.Credentials) {
		t.Errorf("exit = %d: %s", r.code, r.stderr)
	}
	r = runCLI(t, ncfEnv(api.env()), "apply", "--file", p)
	if r.code != exitCode(apperr.Usage) {
		t.Errorf("no digest: exit = %d", r.code)
	}
}

func TestPlanOwnSpaceIncludesCustomerNamesNotInUse(t *testing.T) {
	api := ncfAPI(t)
	p := writeDesired(t, desiredFixture)
	runCLI(t, ncfEnv(Env{}), "add", "--file", p, "block-v4", "192.0.2.200", "--ticket", "T", "--reason", "r")
	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p)
	doc := decode[ops.PlanDoc](t, r.stdout, "prolexic.plan.v1")
	if r.code != exitCode(apperr.Validation) || len(doc.Findings) != 1 || !strings.Contains(doc.Findings[0].Message, "analytics example-old/") {
		t.Errorf("exit = %d, findings = %+v", r.code, doc.Findings)
	}
}

func TestPlanRejectsOurOwnASNFromBGPSessions(t *testing.T) {
	api := ncfAPI(t)
	p := writeDesired(t, desiredFixture)
	runCLI(t, ncfEnv(Env{}), "add", "--file", p, "block-v4", "ASN::64500", "--ticket", "T", "--reason", "r")
	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p)
	doc := decode[ops.PlanDoc](t, r.stdout, "prolexic.plan.v1")
	if r.code != exitCode(apperr.Validation) || len(doc.Findings) != 1 || doc.Findings[0].Code != "own_space" ||
		!strings.Contains(doc.Findings[0].Message, "our own AS (analytics example-a)") {
		t.Errorf("exit = %d, findings = %+v", r.code, doc.Findings)
	}
}

func TestPlanCustomerNameWithoutRoutedHasNoASNs(t *testing.T) {
	api := ncfAPI(t)
	api.json("POST /prolexic-analytics/v2/routed/tunnel/bgp-sessions", 404, `{"errorCode":"NOT_FOUND","message":"no routed service"}`)
	p := writeDesired(t, desiredFixture)
	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p)
	doc := decode[ops.PlanDoc](t, r.stdout, "prolexic.plan.v1")
	if r.code != 0 || !slices.ContainsFunc(doc.Findings, func(f ncf.Finding) bool { return f.Code == "own_space_asn_unknown" }) {
		t.Errorf("exit = %d, findings = %+v; a 404 must be visible", r.code, doc.Findings)
	}
}

// A protected subnet Analytics reports in a form prolexic can't read is own
// space that can't be checked against: the plan can't pass.
func TestPlanRefusesUnreadableLiveOwnSpace(t *testing.T) {
	api := ncfAPI(t)
	api.json("GET /prolexic-analytics/v2/metric-types/example-a", 200, `{"currentContract":"example-a","status":true,
	  "data":{"fbm":{"metrics":{"bandwidth":{"subnets":["198.51.100.128/25","203.0.113.0-203.0.113.255"]},"packets":{"subnets":[]}}}}}`)
	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", writeDesired(t, desiredFixture))
	if r.code != exitCode(apperr.Validation) || !strings.Contains(r.stdout, `"code": "own_space_unreadable"`) {
		t.Errorf("exit %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// So is a BGP session without a usable AS number: a deny entry for that AS
// would go unchecked.
func TestPlanRefusesUnreadableLiveOwnASN(t *testing.T) {
	for name, sessions := range map[string]string{
		"missing":      `[{"asn":64500,"dataCenter":"DC-A","routerName":"edge-1"},{"dataCenter":"DC-B","routerName":"edge-2"}]`,
		"out of range": `[{"asn":64500,"dataCenter":"DC-A","routerName":"edge-1"},{"asn":4294967296,"dataCenter":"DC-B","routerName":"edge-2"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			api := ncfAPI(t)
			api.json("POST /prolexic-analytics/v2/routed/tunnel/bgp-sessions", 200, sessions)
			r := runCLI(t, ncfEnv(api.env()), "plan", "--file", writeDesired(t, desiredFixture))
			if r.code != exitCode(apperr.Validation) || !strings.Contains(r.stdout, `"code": "own_space_unreadable"`) {
				t.Errorf("exit %d:\n%s%s", r.code, r.stdout, r.stderr)
			}
		})
	}
}

// Live NCF refuses a version whose entries match an existing one's, so a
// reverted change must re-activate the version that holds them: the plan
// says so, and apply's only write is that activation.
func TestRevertReactivatesThroughTheCLI(t *testing.T) {
	api, ncfState := ncfAPIState(t)
	p := writeDesired(t, desiredFixture)
	env := ncfEnv(api.env())
	read := env.Getenv
	env.Getenv = func(k string) string { return read(strings.Replace(k, "AKAMAI_WRITE_", "AKAMAI_", 1)) }
	saved := filepath.Join(t.TempDir(), "plan.json")
	applyFile := func() result {
		t.Helper()
		if r := runCLI(t, env, "plan", "--file", p, "--out", saved); r.code != 0 && r.code != exitCode(apperr.Drift) {
			t.Fatalf("plan exit = %d: %s%s", r.code, r.stdout, r.stderr)
		}
		return runCLI(t, env, "apply", "--file", p, "--plan", saved, "--interval", "1ms", "--timeout", "5s")
	}

	runCLI(t, ncfEnv(Env{}), "add", "--file", p, "block-v4", "198.51.100.9", "--ticket", "T", "--reason", "r")
	if r := applyFile(); r.code != 0 {
		t.Fatalf("apply exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	runCLI(t, ncfEnv(Env{}), "remove", "--file", p, "block-v4", "198.51.100.9", "--ticket", "T")

	r := runCLI(t, ncfEnv(api.env()), "plan", "--file", p, "--format", "text")
	if !strings.Contains(r.stdout, "reactivates V1, which already holds exactly these entries") {
		t.Errorf("plan text lacks the reactivation:\n%s", r.stdout)
	}
	callsBefore := len(api.calls)
	r = applyFile()
	if r.code != 0 {
		t.Fatalf("apply exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	doc := decode[ops.ApplyDoc](t, r.stdout, "prolexic.apply.v1")
	if a := doc.Result.Aliases[0]; a.Version != "V1" || !a.Reused || a.Status != ncf.StatusDeployed {
		t.Errorf("result = %+v", a)
	}
	if !strings.Contains(r.stderr, "prolexic: reusing block-v4 V1, which already holds the desired entries") {
		t.Errorf("progress lacks the reuse:\n%s", r.stderr)
	}
	var writes []string
	for _, c := range api.calls[callsBefore:] {
		if c.Method != "GET" && !strings.Contains(c.Path, "prolexic-analytics") {
			writes = append(writes, c.Method+" "+c.Path)
		}
	}
	if want := []string{"PATCH /network-cloud-firewall/v2/aliases/101/versions/V1/activate"}; !slices.Equal(writes, want) {
		t.Errorf("writes = %v, want %v", writes, want)
	}
	ncfState.mu.Lock()
	defer ncfState.mu.Unlock()
	if a := ncfState.aliases[0]; a.Active != 1 || len(a.Versions) != 2 {
		t.Errorf("active V%d with %d versions; want V1 of 2", a.Active, len(a.Versions))
	}
}

// An alias the file gives no id is created by apply: the plan text says so,
// apply's only alias write is the create (before any activation), the result
// names the new id, and verify finds the alias by name.
func TestCreateAliasThroughTheCLI(t *testing.T) {
	api, ncfState := ncfAPIState(t)
	f, _, err := ncf.Decode(strings.NewReader(desiredFixture))
	if err != nil {
		t.Fatal(err)
	}
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "block-new", Type: "SOURCE", IPVersion: "V4", Role: ncf.RoleDeny, Entries: []ncf.Entry{{CIDR: "198.51.100.32/27"}}})
	b, err := ncf.Canonical(f)
	if err != nil {
		t.Fatal(err)
	}
	p := writeDesired(t, string(b))
	env := ncfEnv(api.env())
	read := env.Getenv
	env.Getenv = func(k string) string { return read(strings.Replace(k, "AKAMAI_WRITE_", "AKAMAI_", 1)) }

	if r := runCLI(t, env, "plan", "--file", p, "--format", "text"); !strings.Contains(r.stdout, "+ block-new (new) SOURCE V4: creates it, active on arrival") {
		t.Errorf("plan text lacks the create (exit %d):\n%s%s", r.code, r.stdout, r.stderr)
	}
	saved := filepath.Join(t.TempDir(), "plan.json")
	if r := runCLI(t, env, "plan", "--file", p, "--out", saved); r.code != 0 && r.code != exitCode(apperr.Drift) {
		t.Fatalf("plan exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	before := len(api.calls)
	r := runCLI(t, env, "apply", "--file", p, "--plan", saved, "--interval", "1ms", "--timeout", "5s")
	if r.code != 0 {
		t.Fatalf("apply exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
	doc := decode[ops.ApplyDoc](t, r.stdout, "prolexic.apply.v1")
	i := slices.IndexFunc(doc.Result.Aliases, func(a ncf.AliasApply) bool { return a.Name == "block-new" })
	if i < 0 || !doc.Result.Aliases[i].AliasCreated || doc.Result.Aliases[i].ID != 901 || doc.Result.Aliases[i].Status != ncf.StatusActive {
		t.Fatalf("result = %+v", doc.Result.Aliases)
	}
	var writes []string
	for _, c := range api.calls[before:] {
		if c.Method != "GET" && !strings.Contains(c.Path, "prolexic-analytics") {
			writes = append(writes, c.Method+" "+c.Path)
		}
	}
	if want := []string{"POST /network-cloud-firewall/v2/aliases"}; !slices.Equal(writes, want) {
		t.Errorf("writes = %v, want %v", writes, want)
	}
	ncfState.mu.Lock()
	created := ncfState.AliasCreates
	ncfState.mu.Unlock()
	if len(created) != 1 || created[0]["aliasName"] != "block-new" || created[0]["aliasListType"] != "SOURCE" || created[0]["ipVersion"] != "V4" {
		t.Errorf("create requests = %v", created)
	}
	if r := runCLI(t, ncfEnv(api.env()), "verify", "--plan", saved); r.code != 0 {
		t.Errorf("verify exit = %d: %s%s", r.code, r.stdout, r.stderr)
	}
}

// A DIPA alias holds destination IPs only: add refuses a GEO:: entry in one
// offline, and writes nothing.
func TestAddRefusesGeoOnADIPAAlias(t *testing.T) {
	f, _, err := ncf.Decode(strings.NewReader(desiredFixture))
	if err != nil {
		t.Fatal(err)
	}
	f.Aliases = append(f.Aliases, ncf.Alias{Name: "dst", ID: 102, Type: "DIPA", Role: ncf.RoleDestination, Entries: []ncf.Entry{{CIDR: "203.0.113.0/26"}}})
	b, err := ncf.Canonical(f)
	if err != nil {
		t.Fatal(err)
	}
	p := writeDesired(t, string(b))
	r := runCLI(t, ncfEnv(Env{}), "add", "--file", p, "--ticket", "SEC-9", "--reason", "r", "dst", "GEO::US")
	doc := decode[ops.ChangeDoc](t, r.stdout, "prolexic.change.v1")
	if r.code != exitCode(apperr.Validation) || doc.Written || readFile(t, p) != string(b) ||
		!slices.ContainsFunc(doc.Findings, func(x ncf.Finding) bool { return x.Code == "entry_type" && x.Entry == "GEO::US" }) {
		t.Errorf("exit = %d, doc = %+v", r.code, doc)
	}
}
