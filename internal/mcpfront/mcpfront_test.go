package mcpfront

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/dvmrry/akamai-prolexic/internal/akamai"
	"github.com/dvmrry/akamai-prolexic/internal/analytics"
	"github.com/dvmrry/akamai-prolexic/internal/apperr"
	"github.com/dvmrry/akamai-prolexic/internal/ncf"
	"github.com/dvmrry/akamai-prolexic/internal/ops"
)

// offline is a runtime with no API access: the offline tools need none, and
// any other tool fails with a credentials error.
func offline() *ops.Runtime {
	return &ops.Runtime{
		ReadClient: func() (*akamai.Client, error) {
			return nil, apperr.New(apperr.Credentials, "no credentials in this test")
		},
		Now: func() time.Time { return time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC) },
		Bogons: slices.DeleteFunc(slices.Clone(ncf.Bogons), func(p netip.Prefix) bool {
			return slices.Contains(ncf.DocumentationRanges, p)
		}),
		ReservedASNs: slices.DeleteFunc(slices.Clone(ncf.ReservedASNs), func(r ncf.ASNRange) bool { return slices.Contains(ncf.DocumentationASNs, r) }),
	}
}

// connect is an MCP client session with a front over in-memory transports.
func connect(t *testing.T, o Options) *mcp.ClientSession {
	t.Helper()
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close(); ss.Close() })
	return cs
}

// call runs a tool and returns its result's text contents.
func call(t *testing.T, cs *mcp.ClientSession, name string, args any) (texts []string, isError bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for _, c := range res.Content {
		texts = append(texts, c.(*mcp.TextContent).Text)
	}
	return texts, res.IsError
}

// writeDesired writes a canonical desired file under dir.
func writeDesired(t *testing.T, dir string, f *ncf.File) string {
	t.Helper()
	b, err := ncf.Canonical(f)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "desired.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func desired(entries ...ncf.Entry) *ncf.File {
	return &ncf.File{Schema: ncf.DesiredSchemaID, AccountID: "A-EXAMPLE",
		OwnSpace: ncf.OwnSpace{Prefixes: []string{"203.0.113.0/24"}, Aliases: []string{}},
		Aliases:  []ncf.Alias{{Name: "block-v4", ID: 101, Type: "SOURCE", Role: ncf.RoleDeny, Entries: entries}}}
}

// The front can't write to the API: no apply tool, and no write client.
func TestReadOnly(t *testing.T) {
	rt := offline()
	rt.WriteClient = rt.ReadClient
	if _, err := New(Options{Runtime: rt, Root: t.TempDir()}); err == nil {
		t.Error("New accepted a runtime with a write client")
	}
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		if strings.Contains(tl.Name, "apply") {
			t.Errorf("tool %s offers apply", tl.Name)
		}
	}
	if !strings.Contains(Instructions, "There is no apply") || !strings.Contains(Instructions, "version control") {
		t.Error("the instructions don't say apply goes through version control")
	}
}

// Every tool has a strict object schema and a description; a tool that
// writes a local file says so, and the rest are read-only.
func TestToolSchemas(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	writes := []string{"add", "plan", "fmt", "prune", "remove", "export"}
	for _, tl := range res.Tools {
		var s map[string]any
		b, _ := json.Marshal(tl.InputSchema)
		if err := json.Unmarshal(b, &s); err != nil || s["type"] != "object" || s["additionalProperties"] != false {
			t.Errorf("%s: schema %s", tl.Name, b)
		}
		if tl.Description == "" || tl.Annotations == nil || tl.Annotations.ReadOnlyHint == slices.Contains(writes, tl.Name) {
			t.Errorf("%s: description %q, annotations %+v", tl.Name, tl.Description, tl.Annotations)
		}
	}
}

// A default the schema shows is the one the CLI uses: the tags restate ops
// and ncf constants, which tags can't reference.
func TestSchemaDefaultsMatchTheConstants(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defaults := map[string]any{}
	for _, tl := range res.Tools {
		b, _ := json.Marshal(tl.InputSchema)
		var s struct {
			Properties map[string]struct {
				Default any `json:"default"`
			} `json:"properties"`
		}
		_ = json.Unmarshal(b, &s)
		for name, p := range s.Properties {
			if p.Default != nil {
				defaults[tl.Name+"."+name] = p.Default
			}
		}
	}
	for key, want := range map[string]any{
		"routed_check.expect":   string(analytics.ExpectPresent),
		"routed_check.interval": ops.DefaultCheckInterval.String(),
		"plan.maxRemovals":      float64(ncf.DefaultMaxRemovals),
		"metrics.samples":       float64(ops.MetricsDefaultSamples),
		"time_series.source":    ops.TimeSeriesDefaultSource,
		"export.role":           string(ncf.RoleDeny),
	} {
		if defaults[key] != want {
			t.Errorf("%s: default %#v, want %#v", key, defaults[key], want)
		}
	}
}

func TestValidateAndAdd(t *testing.T) {
	root := t.TempDir()
	writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
	cs := connect(t, Options{Runtime: offline(), Root: root})

	texts, isErr := call(t, cs, "validate", map[string]any{"file": "desired.json"})
	if isErr || !strings.Contains(texts[0], `"schema": "prolexic.validate.v1"`) || !strings.Contains(texts[0], `"valid": true`) {
		t.Fatalf("validate: %v %q", isErr, texts)
	}
	texts, isErr = call(t, cs, "add", map[string]any{"file": "desired.json", "alias": "block-v4", "entries": []string{"198.51.100.9"}, "ticket": "SEC-1", "reason": "scanner"})
	if isErr || !strings.Contains(texts[0], `"written": true`) {
		t.Fatalf("add: %v %q", isErr, texts)
	}
	b, _ := os.ReadFile(filepath.Join(root, "desired.json"))
	if !strings.Contains(string(b), "198.51.100.9/32") {
		t.Errorf("file = %s", b)
	}

	// A blocked change is data, not a tool error: the document and the
	// outcome beside it.
	texts, isErr = call(t, cs, "add", map[string]any{"file": "desired.json", "alias": "block-v4", "entries": []string{"198.51.100.9"}, "ticket": "SEC-1", "reason": "again"})
	if isErr || len(texts) != 2 || !strings.HasPrefix(texts[1], "outcome: validation:") || !strings.Contains(texts[0], `"written": false`) {
		t.Errorf("blocked add: %v %q", isErr, texts)
	}
	// A request the operation refuses is a tool error with the error document.
	texts, isErr = call(t, cs, "add", map[string]any{"file": "desired.json", "alias": "block-v4", "entries": []string{"198.51.100.10"}, "ticket": " ", "reason": "r"})
	if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "usage"`) {
		t.Errorf("blank ticket: %v %q", isErr, texts)
	}
}

// File arguments stay inside the root: no absolute path elsewhere, no
// climbing out, no symbolic link.
func TestPathsStayInTheRoot(t *testing.T) {
	root, elsewhere := t.TempDir(), t.TempDir()
	outside := writeDesired(t, elsewhere, desired())
	if err := os.Symlink(outside, filepath.Join(root, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, "dir")); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, Options{Runtime: offline(), Root: root})
	for _, p := range []string{outside, "../" + filepath.Base(elsewhere) + "/desired.json", "link.json", "dir/desired.json", "nope/desired.json"} {
		texts, isErr := call(t, cs, "validate", map[string]any{"file": p})
		if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "usage"`) {
			t.Errorf("%s: %v %q", p, isErr, texts)
		}
	}
}

// Unknown arguments are refused, not ignored.
func TestUnknownArgumentsRefused(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	texts, isErr := call(t, cs, "validate", map[string]any{"file": "desired.json", "apply": true})
	if !isErr || !strings.Contains(texts[len(texts)-1], "unknown field") {
		t.Errorf("%v %q", isErr, texts)
	}
}

// Text from the file or the API reaches the model escaped: an invisible
// character can't hide in a result.
func TestResultsAreEscaped(t *testing.T) {
	root := t.TempDir()
	zw := string(rune(0x200b))
	writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25", Reason: "scan" + zw + "ner"}))
	cs := connect(t, Options{Runtime: offline(), Root: root})
	texts, _ := call(t, cs, "validate", map[string]any{"file": "desired.json"})
	if strings.Contains(texts[0], zw) || !strings.Contains(texts[0], "invisible_character") {
		t.Errorf("%q", texts[0])
	}
}

// The tools are exactly these: no apply, nothing missing.
func TestToolNames(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tl := range res.Tools {
		got = append(got, tl.Name)
	}
	slices.Sort(got)
	want := []string{
		"acl_deployment", "acl_show", "acl_test", "acl_versions", "add", "alias_show", "alias_versions", "aliases_list",
		"attack_show", "attacks_list", "customers", "events", "export", "fmt", "managed_acl", "managed_rule_hits",
		"metrics", "plan", "protected", "prune", "remove", "routed_check", "routed_health", "routed_routes", "routed_sessions",
		"rule_hit_show", "rule_hits_list", "scrub_centers", "status", "target_show", "targets_list", "time_series",
		"validate", "verify",
	}
	if !slices.Equal(got, want) {
		t.Errorf("tools\n got %v\nwant %v", got, want)
	}
}

// Every tool that calls the API maps valid minimal arguments, passes the
// operation's checks and reaches the read client, which here has no
// credentials.
func TestEveryAPIToolReachesTheAPI(t *testing.T) {
	root := t.TempDir()
	writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
	if err := os.WriteFile(filepath.Join(root, "plan.json"), []byte(`{"schema":"prolexic.plan.v1","digest":"d","fileDigest":"f","settings":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, Options{Runtime: offline(), Root: root})
	packet := map[string]any{"protocol": "tcp", "srcIp": "198.51.100.7", "dstIp": "203.0.113.5", "srcPort": 1234, "dstPort": 443}
	cases := map[string]map[string]any{
		"status":            {},
		"routed_check":      {"prefix": "198.51.100.0/24"},
		"attacks_list":      {},
		"plan":              {"file": "desired.json"},
		"aliases_list":      {},
		"alias_show":        {"name": "example-a"},
		"alias_versions":    {"name": "example-a"},
		"acl_versions":      {},
		"acl_show":          {},
		"acl_deployment":    {},
		"acl_test":          {"packets": []any{packet}},
		"managed_acl":       {"policyDomain": "example-a"},
		"managed_rule_hits": {"policyDomain": "example-a", "rule": "r-1", "since": "1h"},
		"rule_hits_list":    {},
		"rule_hit_show":     {"rule": "r-1", "since": "1h"},
		"attack_show":       {"customer": "example-a", "id": 1},
		"events":            {"customers": []string{"example-a"}, "criticalOnly": true, "since": "1h"},
		"metrics":           {"customers": []string{"example-a"}, "types": []string{"fbm:bandwidth:tcp"}, "subnet": "203.0.113.0/24"},
		"time_series":       {"destinations": []string{"203.0.113.5"}},
		"protected":         {"customers": []string{"example-a"}},
		"customers":         {},
		"scrub_centers":     {},
		"routed_sessions":   {"customers": []string{"example-a"}},
		"routed_routes":     {"customers": []string{"example-a"}, "prefix": "198.51.100.0/24"},
		"routed_health":     {"customers": []string{"example-a"}},
		"targets_list":      {},
		"target_show":       {"id": "example-a"},
		"export":            {"file": "exported.json"},
		"verify":            {"plan": "plan.json"},
	}
	for name, args := range cases {
		texts, isErr := call(t, cs, name, args)
		if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "credentials"`) {
			t.Errorf("%s: %v %q", name, isErr, texts)
		}
	}
}

// The local tools that edit the desired file work under the root.
func TestFmtAndRemove(t *testing.T) {
	root := t.TempDir()
	p := writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}, ncf.Entry{CIDR: "198.51.100.0/24"}))
	cs := connect(t, Options{Runtime: offline(), Root: root})

	texts, isErr := call(t, cs, "fmt", map[string]any{"file": "desired.json", "check": true})
	if isErr || !strings.Contains(texts[0], `"schema": "prolexic.fmt.v1"`) {
		t.Fatalf("fmt check: %v %q", isErr, texts)
	}
	texts, isErr = call(t, cs, "remove", map[string]any{"file": "desired.json", "alias": "block-v4", "entries": []string{"198.51.100.0/24"}, "ticket": "SEC-1"})
	if isErr || !strings.Contains(texts[0], `"written": true`) {
		t.Fatalf("remove: %v %q", isErr, texts)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "198.51.100.0/24") || !strings.Contains(string(b), "192.0.2.0/25") {
		t.Errorf("file = %s", b)
	}
	texts, isErr = call(t, cs, "remove", map[string]any{"file": "desired.json", "alias": "block-v4", "entries": []string{"192.0.2.0/25"}, "ticket": " "})
	if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "usage"`) {
		t.Errorf("blank ticket: %v %q", isErr, texts)
	}
	texts, isErr = call(t, cs, "fmt", map[string]any{"file": "desired.json"})
	if isErr || !strings.Contains(texts[0], `"schema": "prolexic.fmt.v1"`) {
		t.Errorf("fmt: %v %q", isErr, texts)
	}
}

// An argument the operation refuses is refused before any client is built:
// without credentials the agent still learns what's wrong with its call.
func TestArgumentChecksComeFirst(t *testing.T) {
	root := t.TempDir()
	writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
	cs := connect(t, Options{Runtime: offline(), Root: root})
	for key, args := range map[string]map[string]any{
		"alias_show":              {},
		"alias_versions":          {"name": "block-v4", "id": 101},
		"alias_show, negative id": {"id": -4},
		"export":                  {"file": "desired.json", "role": ""},
		"plan":                    {"file": "desired.json", "maxRemovals": -5},
		"plan, loosened":          {"file": "desired.json", "maxRemovals": -1},
		"plan, raised":            {"file": "desired.json", "maxRemovals": 11},
	} {
		name, _, _ := strings.Cut(key, ",")
		texts, isErr := call(t, cs, name, args)
		if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "usage"`) {
			t.Errorf("%s %v: %v %q", key, args, isErr, texts)
		}
	}
}

// Documents show file paths as the agent gave them, relative to the root:
// no local directory reaches the model, or a saved plan.
func TestDocumentsShowRelativePaths(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeDesired(t, filepath.Join(root, "sub"), desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
	cs := connect(t, Options{Runtime: offline(), Root: root})
	texts, isErr := call(t, cs, "validate", map[string]any{"file": "sub/desired.json"})
	real, _ := filepath.EvalSymlinks(root)
	if isErr || !strings.Contains(texts[0], `"file": "sub/desired.json"`) || strings.Contains(texts[0], root) || strings.Contains(texts[0], real) {
		t.Errorf("%v %q", isErr, texts)
	}
}

// Tool calls run concurrently: two changes to one file must both land, not
// the last write over the first.
func TestConcurrentChangesToOneFileBothLand(t *testing.T) {
	for i := range 10 {
		root := t.TempDir()
		writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
		cs := connect(t, Options{Runtime: offline(), Root: root})
		var wg sync.WaitGroup
		for _, e := range []string{"198.51.100.10", "198.51.100.11"} {
			wg.Go(func() {
				if texts, isErr := call(t, cs, "add", map[string]any{"file": "desired.json", "alias": "block-v4", "entries": []string{e}, "ticket": "SEC-1", "reason": "r"}); isErr {
					t.Errorf("add %s: %q", e, texts)
				}
			})
		}
		wg.Wait()
		b, _ := os.ReadFile(filepath.Join(root, "desired.json"))
		if !strings.Contains(string(b), "198.51.100.10/32") || !strings.Contains(string(b), "198.51.100.11/32") {
			t.Fatalf("run %d: an entry was lost:\n%s", i, b)
		}
	}
}

// A document returned with an error (a plan whose save failed) keeps its
// outcome note: the error must not hide the document's own verdict.
func TestOutcomeSurvivesAnError(t *testing.T) {
	f := &front{rt: offline()}
	doc := &ops.ValidateDoc{File: "desired.json", Findings: []ncf.Finding{{Severity: ncf.Error, Code: "entry", Message: "bad"}}}
	res := f.result(doc, apperr.New(apperr.Usage, "save plan.json: permission denied"))
	var texts []string
	for _, c := range res.Content {
		texts = append(texts, c.(*mcp.TextContent).Text)
	}
	if !res.IsError || len(texts) != 3 || !strings.HasPrefix(texts[1], "outcome: validation:") || !strings.Contains(texts[2], "permission denied") {
		t.Errorf("%v %q", res.IsError, texts)
	}
}

// Every file argument is confined, not only validate's: plan's out and
// verify's plan too. Only .json files outside hidden directories, and no
// error names the root's local path.
func TestEveryFileArgumentIsConfined(t *testing.T) {
	root := t.TempDir()
	writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
	for _, d := range []string{".git", ".github"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	real, _ := filepath.EvalSymlinks(root)
	cs := connect(t, Options{Runtime: offline(), Root: root})
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"plan", map[string]any{"file": "desired.json", "out": ".git/x.json"}},
		{"plan", map[string]any{"file": "desired.json", "out": ".github/x.json"}},
		{"plan", map[string]any{"file": "desired.json", "out": "notes.md"}},
		{"plan", map[string]any{"file": "desired.json", "out": "../x.json"}},
		{"verify", map[string]any{"plan": "../plan.json"}},
		{"verify", map[string]any{"plan": ".git/plan.json"}},
		{"export", map[string]any{"file": ".git/desired.json"}},
		{"validate", map[string]any{"file": "missing.json"}},
	} {
		texts, isErr := call(t, cs, c.tool, c.args)
		last := texts[len(texts)-1]
		if !isErr || strings.Contains(last, root) || strings.Contains(last, real) {
			t.Errorf("%s %v: %v %q", c.tool, c.args, isErr, texts)
		}
	}
	for _, d := range []string{".git", ".github"} {
		if entries, _ := os.ReadDir(filepath.Join(root, d)); len(entries) != 0 {
			t.Errorf("%s gained %d files", d, len(entries))
		}
	}
}

// Argument names match the schema exactly, and an explicit empty duration is
// an error, not "absent".
func TestArgumentsAreExact(t *testing.T) {
	root := t.TempDir()
	writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
	cs := connect(t, Options{Runtime: offline(), Root: root})
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"validate", map[string]any{"File": "desired.json"}},
		{"routed_check", map[string]any{"Prefix": "203.0.113.0/24"}},
		{"attacks_list", map[string]any{"since": ""}},
		{"routed_check", map[string]any{"prefix": "203.0.113.0/24", "wait": ""}},
	} {
		texts, isErr := call(t, cs, c.tool, c.args)
		if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "usage"`) {
			t.Errorf("%s %v: %v %q", c.tool, c.args, isErr, texts)
		}
	}
}

// The limits a schema states are the ones the operations enforce: tags and
// descriptions restate constants, which they can't reference.
func TestSchemaLimitsMatchTheConstants(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	props := map[string]map[string]any{}
	for _, tl := range res.Tools {
		b, _ := json.Marshal(tl.InputSchema)
		var s struct {
			Properties map[string]map[string]any `json:"properties"`
		}
		_ = json.Unmarshal(b, &s)
		for name, p := range s.Properties {
			props[tl.Name+"."+name] = p
		}
	}
	if p := props["plan.maxRemovals"]; p["minimum"] != float64(0) || p["maximum"] != float64(ncf.DefaultMaxRemovals) {
		t.Errorf("plan.maxRemovals: %v", p)
	}
	if p := props["metrics.samples"]; p["minimum"] != float64(1) || p["default"] != float64(ops.MetricsDefaultSamples) {
		t.Errorf("metrics.samples: %v", p)
	}
	if d, _ := props["routed_check.interval"]["description"].(string); !strings.Contains(d, "at least "+short(ops.MinCheckInterval)) {
		t.Errorf("routed_check.interval: %q", d)
	}
	if d, _ := props["routed_check.wait"]["description"].(string); !strings.Contains(d, "at most "+short(ops.MaxCheckWait)) {
		t.Errorf("routed_check.wait: %q", d)
	}
}

// On a case-insensitive disk (macOS), two spellings of one file must not
// race each other's changes.
func TestConcurrentChangesUnderTwoSpellingsBothLand(t *testing.T) {
	root := t.TempDir()
	writeDesired(t, root, desired(ncf.Entry{CIDR: "192.0.2.0/25"}))
	if _, err := os.Stat(filepath.Join(root, "Desired.json")); err != nil {
		t.Skip("case-sensitive filesystem")
	}
	cs := connect(t, Options{Runtime: offline(), Root: root})
	var wg sync.WaitGroup
	for i := range 10 {
		name := []string{"desired.json", "Desired.json"}[i%2]
		wg.Go(func() {
			if texts, isErr := call(t, cs, "add", map[string]any{"file": name, "alias": "block-v4", "entries": []string{fmt.Sprintf("198.51.100.%d", 10+i)}, "ticket": "SEC-1", "reason": "r"}); isErr {
				t.Errorf("add via %s: %q", name, texts)
			}
		})
	}
	wg.Wait()
	b, _ := os.ReadFile(filepath.Join(root, "desired.json"))
	for i := range 10 {
		if e := fmt.Sprintf("198.51.100.%d/32", 10+i); !strings.Contains(string(b), e) {
			t.Errorf("%s was lost", e)
		}
	}
}

// Nested names are exact too: a packet's SRCIP is not its srcIp.
func TestNestedArgumentsAreExact(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	texts, isErr := call(t, cs, "acl_test", map[string]any{"packets": []any{map[string]any{"protocol": "tcp", "SRCIP": "192.0.2.1", "dstIp": "198.51.100.1"}}})
	if !isErr || !strings.Contains(texts[len(texts)-1], `unknown field \"packets.0.SRCIP\"`) {
		t.Errorf("%v %q", isErr, texts)
	}
}

// An explicit empty customer name is an error: dropping it would query no
// names and report an empty success ("no events").
func TestEmptyCustomerNameRefused(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	for _, tool := range []string{"events", "attacks_list", "protected", "routed_sessions"} {
		texts, isErr := call(t, cs, tool, map[string]any{"customers": []string{""}})
		if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "usage"`) {
			t.Errorf("%s: %v %q", tool, isErr, texts)
		}
	}
}

// At most maxWaitingChecks routed_check calls wait at once; one more is
// refused before it reaches the API, and a single check still runs.
func TestWaitingChecksAreCapped(t *testing.T) {
	f := &front{rt: offline(), waits: make(chan struct{}, maxWaitingChecks)}
	for range maxWaitingChecks {
		f.waits <- struct{}{}
	}
	wait := "10m"
	_, err := routedCheckTool.run(context.Background(), f, routedCheckArgs{Prefix: "203.0.113.0/24", Wait: &wait})
	if apperr.KindOf(err) != apperr.Usage || !strings.Contains(err.Error(), "already waiting") {
		t.Errorf("a fifth waiting check: %v", err)
	}
	if _, err := routedCheckTool.run(context.Background(), f, routedCheckArgs{Prefix: "203.0.113.0/24"}); apperr.KindOf(err) != apperr.Credentials {
		t.Errorf("a check without a wait: %v (want it to reach the API)", err)
	}
}

// prune with no aliases prunes every alias; an explicit empty list is an
// error, never every alias.
func TestPruneTool(t *testing.T) {
	dir := t.TempDir()
	writeDesired(t, dir, desired(ncf.Entry{CIDR: "192.0.2.0/25"}, ncf.Entry{CIDR: "198.51.100.7/32", Ticket: "SEC-1", Expires: "2026-10-01"}))
	cs := connect(t, Options{Runtime: offline(), Root: dir})
	texts, isErr := call(t, cs, "prune", map[string]any{"file": "desired.json", "aliases": []string{}, "ticket": "SEC-2"})
	if !isErr {
		t.Errorf("an empty list: %q", texts)
	}
	texts, isErr = call(t, cs, "prune", map[string]any{"file": "desired.json", "ticket": "SEC-2"})
	if isErr || len(texts) == 0 || !strings.Contains(texts[0], `"written": true`) || !strings.Contains(texts[0], "198.51.100.7/32") {
		t.Errorf("every alias: %v %q", isErr, texts)
	}
}

// Given rules are checked before anything reaches the API: an empty list is
// no rules, not a request to test production, and a version with them is
// refused.
func TestACLTestGivenRulesRefused(t *testing.T) {
	cs := connect(t, Options{Runtime: offline(), Root: t.TempDir()})
	packets := []any{map[string]any{"protocol": "ip", "srcIp": "192.0.2.1", "dstIp": "198.51.100.1"}}
	for name, args := range map[string]map[string]any{
		"empty":        {"packets": packets, "rules": []string{}},
		"with version": {"packets": packets, "rules": []string{"permit ip any any"}, "version": 8},
		"blank rule":   {"packets": packets, "rules": []string{"permit ip any any", " "}},
	} {
		texts, isErr := call(t, cs, "acl_test", args)
		if !isErr || !strings.Contains(texts[len(texts)-1], `"kind": "usage"`) {
			t.Errorf("%s: %v %q", name, isErr, texts)
		}
	}
}
