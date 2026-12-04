package ops

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/dvmrry/akamai-prolexic/internal/apperr"
	"github.com/dvmrry/akamai-prolexic/internal/ncf/ncfapi"
	"github.com/dvmrry/akamai-prolexic/internal/output"
	"github.com/dvmrry/akamai-prolexic/internal/textsafe"
)

// ACLTestRule is the rule that decided a packet, by its index in the tested
// ACL version (not the renumbered one the analyzer saw), or its place among
// rules given in full, from 1.
type ACLTestRule struct {
	Index   int    `json:"index" doc:"The rule's index in the ACL version, or its place among the given rules (from 1)."`
	ACLText string `json:"aclText"`
}

// ACLTestResult is one packet's verdict.
type ACLTestResult struct {
	Packet         ncfapi.PacketTest `json:"packet" doc:"As sent, with its packetId."`
	Decision       string            `json:"decision" doc:"ALLOW or DENY."`
	ImplicitPermit bool              `json:"implicitPermit" doc:"No rule matched; the default permit applied."`
	Rule           *ACLTestRule      `json:"rule" doc:"The first rule that matched; null on an implicit permit."`
}

// ACLTestDoc is the outcome of testing packets against an ACL version, or
// against rules given in full.
type ACLTestDoc struct {
	output.Header
	Version     int                    `json:"version,omitempty" doc:"The ACL version tested; absent when the rules were given."`
	Production  bool                   `json:"production" doc:"That version is in production."`
	Given       bool                   `json:"given" doc:"The rules tested were given in full, not read from an ACL version."`
	IPVersion   string                 `json:"ipVersion" doc:"V4 or V6, the packets' family: a version's rules of the other family were left out, and given rules were all sent as this family."`
	RulesTested int                    `json:"rulesTested"`
	Results     []ACLTestResult        `json:"results" doc:"One per packet, in the order given."`
	Summary     ncfapi.AnalyzerSummary `json:"summary"`
}

func (*ACLTestDoc) SchemaID() string { return "prolexic.acl-test.v1" }

func (d *ACLTestDoc) WriteText(w io.Writer) error {
	switch {
	case d.Given:
		fmt.Fprint(w, "Given rules")
	case d.Production:
		fmt.Fprintf(w, "ACL version %d (production)", d.Version)
	default:
		fmt.Fprintf(w, "ACL version %d", d.Version)
	}
	fmt.Fprintf(w, ", %d %s rules tested\n", d.RulesTested, d.IPVersion)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PACKET\tFLOW\tVERDICT\tRULE")
	for _, r := range d.Results {
		rule := "implicit permit"
		if r.Rule != nil {
			rule = fmt.Sprintf("#%d %s", r.Rule.Index, r.Rule.ACLText)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Packet.PacketID, packetFlow(r.Packet), r.Decision, rule)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%d allowed, %d denied\n", d.Summary.Allowed, d.Summary.Denied)
	return err
}

func packetFlow(p ncfapi.PacketTest) string {
	end := func(ip string, port *int) string {
		if port == nil {
			return ip
		}
		if strings.Contains(ip, ":") {
			return "[" + ip + "]:" + strconv.Itoa(*port)
		}
		return ip + ":" + strconv.Itoa(*port)
	}
	return fmt.Sprintf("%s %s -> %s", p.Protocol, end(p.SrcIP, p.SrcPort), end(p.DstIP, p.DstPort))
}

// ACLTestInput is a set of simulated packets and the rules to test them
// against: an ACL version's, or rules given in full.
type ACLTestInput struct {
	Version int                 // the ACL version number; zero means the version in production
	Rules   []string            // rules in evaluation order, tested in place of a version's; nil tests a version
	Packets []ncfapi.PacketTest // 1 to 5 packets, all of one IP family
}

// ACLTest evaluates rules against the packets with the ACL analyzer: an ACL
// version's, or rules given in full, which need not exist anywhere yet.
// Nothing is changed.
func (r *Runtime) ACLTest(ctx context.Context, in ACLTestInput) (*ACLTestDoc, error) {
	if in.Version < 0 {
		return nil, apperr.New(apperr.Usage, "the ACL version must not be negative")
	}
	if in.Rules != nil && in.Version != 0 {
		return nil, apperr.New(apperr.Usage, "test an ACL version or given rules, not both")
	}
	parsed, err := ncfapi.ParsePackets(in.Packets)
	if err != nil {
		return nil, err
	}
	packets, ipVersion := parsed.List(), parsed.IPVersion()
	var rules []ncfapi.AnalyzerRule
	original := map[int]ncfapi.ACLRuleDetail{}
	if in.Rules != nil {
		if rules, err = givenRules(in.Rules, ipVersion); err != nil {
			return nil, err
		}
		for _, rule := range rules {
			original[rule.Index] = ncfapi.ACLRuleDetail{Index: rule.Index, ACLText: rule.ACLText}
		}
	}

	api, err := r.ncfV2()
	if err != nil {
		return nil, err
	}
	doc := &ACLTestDoc{IPVersion: ipVersion, Given: in.Rules != nil, Results: make([]ACLTestResult, 0, len(packets))}
	if in.Rules == nil {
		if rules, original, err = versionRules(ctx, api, in.Version, ipVersion, doc); err != nil {
			return nil, err
		}
	}
	doc.RulesTested = len(rules)

	resp, err := api.AnalyzeACL(ctx, rules, parsed)
	if err != nil {
		return nil, err
	}
	doc.Summary = resp.Summary
	// Join results to packets on packetId, never on position: a verdict on the
	// wrong packet would answer "is this flow denied?" wrongly and silently.
	byID := make(map[string]ncfapi.AnalyzerResult, len(resp.Results))
	for _, ar := range resp.Results {
		if _, dup := byID[ar.PacketID]; dup {
			return nil, apperr.New(apperr.Upstream, "the analyzer returned two results for packet %q", ar.PacketID)
		}
		byID[ar.PacketID] = ar
	}
	for _, p := range packets {
		if _, ok := byID[p.PacketID]; !ok {
			return nil, apperr.New(apperr.Upstream, "the analyzer returned no result for packet %q", p.PacketID)
		}
	}
	if len(byID) != len(packets) {
		return nil, apperr.New(apperr.Upstream, "the analyzer returned results for packets that were not sent")
	}
	for _, p := range packets {
		ar := byID[p.PacketID]
		res := ACLTestResult{Packet: p, Decision: ar.Decision, ImplicitPermit: ar.ImplicitPermit}
		if ar.MatchedRule != nil {
			orig, ok := original[ar.MatchedRule.Index]
			if !ok {
				return nil, apperr.New(apperr.Upstream, "the analyzer matched rule %d, which was not sent", ar.MatchedRule.Index)
			}
			res.Rule = &ACLTestRule{Index: orig.Index, ACLText: cmp.Or(orig.ACLText, ar.MatchedRule.ACLText)}
		}
		doc.Results = append(doc.Results, res)
	}
	return doc, nil
}

// givenRules checks rules given in full and numbers them from 1, in the
// order given. Each is one line of ACL text, sent as the packets' family.
func givenRules(texts []string, ipVersion string) ([]ncfapi.AnalyzerRule, error) {
	if len(texts) == 0 {
		return nil, apperr.New(apperr.Usage, "no rules to test")
	}
	if len(texts) > ncfapi.MaxAnalyzerRules {
		return nil, apperr.New(apperr.Usage, "%d rules: the analyzer takes at most %d", len(texts), ncfapi.MaxAnalyzerRules)
	}
	rules := make([]ncfapi.AnalyzerRule, 0, len(texts))
	for i, text := range texts {
		switch c, _, bad := textsafe.Find(text); {
		case strings.TrimSpace(text) == "":
			return nil, apperr.New(apperr.Usage, "rule %d is blank", i+1)
		case strings.Contains(text, "\n"):
			return nil, apperr.New(apperr.Usage, "rule %d is more than one line", i+1)
		case bad:
			return nil, apperr.New(apperr.Usage, "rule %d has an invisible character (U+%04X)", i+1, c)
		}
		rules = append(rules, ncfapi.AnalyzerRule{Index: i + 1, ACLText: strings.TrimSpace(text), IPVersion: ipVersion})
	}
	return rules, nil
}

// versionRules is an ACL version's rules of one IP family, renumbered from 1
// for the analyzer, with each one's original rule by its new index. Rules
// without a version (remarks) ride along with whichever family is tested. It
// records the version on doc.
func versionRules(ctx context.Context, api *ncfapi.V2, version int, ipVersion string, doc *ACLTestDoc) ([]ncfapi.AnalyzerRule, map[int]ncfapi.ACLRuleDetail, error) {
	sets, err := api.DeploymentSets(ctx)
	if err != nil {
		return nil, nil, err
	}
	prod, perr := ncfapi.ProductionVersion(sets)
	v := version
	if v == 0 {
		if perr != nil {
			return nil, nil, perr
		}
		v = prod
	}
	got, err := api.ACLVersion(ctx, v)
	if err != nil {
		return nil, nil, err
	}
	doc.Version, doc.Production = cmp.Or(got.Version, v), perr == nil && v == prod

	details := slices.Clone(got.Rules)
	slices.SortStableFunc(details, func(x, y ncfapi.ACLRuleDetail) int { return cmp.Compare(x.Index, y.Index) })
	var rules []ncfapi.AnalyzerRule
	original := map[int]ncfapi.ACLRuleDetail{}
	for _, rule := range details {
		row := ruleRow(rule)
		rv := strings.ToUpper(row.IPVersion)
		if (rv != "" && rv != ipVersion) || rule.ACLText == "" {
			continue
		}
		rules = append(rules, ncfapi.AnalyzerRule{Index: len(rules) + 1, ACLText: rule.ACLText, IPVersion: ipVersion, Comment: rule.Comment})
		original[len(rules)] = rule
	}
	if len(rules) == 0 {
		return nil, nil, apperr.New(apperr.NotFound, "ACL version %d has no %s rules to test", v, ipVersion)
	}
	if len(rules) > ncfapi.MaxAnalyzerRules {
		return nil, nil, apperr.New(apperr.Validation, "ACL version %d has %d %s rules: the analyzer takes at most %d", v, len(rules), ipVersion, ncfapi.MaxAnalyzerRules)
	}
	return rules, original, nil
}
