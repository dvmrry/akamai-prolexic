# ACL rules as desired state

Status: design agreed (decisions at the end), revised after the PR 13 review; nothing built yet. Once it's built, the decisions move into `design.md` and this file goes.

Today `prolexic` manages alias entries and only reads the ACL. No Terraform provider covers Prolexic, so the ACL rules themselves are changed by hand in Control Center, with no review, plan or record. This extends `plan` and `apply` to the rules, through a file of their own but the same plan and apply, keeping every write-path invariant in `AGENTS.md`.

## What NCF v2 offers

From the login-only v2 spec (`spec/ncf-v2/`), in our words:

- **Versions.** List, read, create (as a draft, `CONFIGURATION`, or deployed in the same request), replace a draft's rule set and description, clone a version into a new draft, and change a version's state. States only go forward: a draft can be deployed or deprecated, and a deployed version can be deprecated. Deployment then reports `PROCESSING`, then `PRODUCTION` or `FAILED`.
- **One draft per account.** A create while a draft exists is refused (`CONFIGURATION_VERSION_EXISTS`), and so is a clone. A create whose rules match an existing draft's is refused too (`ALREADY_EXISTS`).
- **Rules.** Each has `aclText`, an optional `comment`, an `ipVersion` and an `index`. Indexes count separately per IP version, from 1, without duplicates, so a rule is identified by its IP version and index together. Each rule has a `ruleUuid`, and rule hits are keyed by it. There are also per-rule create, update and delete calls on the draft.
- **An alias lists the indexes of the rules that use it** (`aclRuleIndexes` live) as bare numbers. An alias has one IP version, so they are indexes within that family.
- **Refusals the server makes at write time.** Each one is a failed apply unless the plan catches it first. All of them join the transport's refusal list, so a refused write exits 6 like the alias refusals:
  - `INVALID_ACL_TEXT`;
  - `DUPLICATE_ACL_TEXT`, the same text twice in one IP version;
  - `EXCEEDS_ACL_LIMIT`, the account's rule limit;
  - `ANY_DESTINATION_NOT_ALLOWED`, an `any` destination on an account with no network prefixes;
  - `DESTINATION_NOT_ALLOWED`, a destination prefix that isn't the account's;
  - `INVALID_ASN`;
  - `ACL_RULES_CREATION_OR_UPDATE_NOT_ALLOWED`, an account barred from rule changes;
  - `CONFIGURATION_VERSION_EXISTS` and `ALREADY_EXISTS`.

## What live showed (read key, 2026-12-04)

- **The account had a draft open:** a clone of production that someone made for a case, over a week before the latest alias activation. It isn't a by-product of deploying. Every Control Center change starts as such a clone, so a draft whose rules equal production's is someone's work in progress, not an orphan.
- **Activating an alias touches the ACL versions that use it.** Their "updated" stamps change in the same second, and production follows without a separate ACL deployment.
- **Cloning gives every rule a new UUID,** so rule-hit history starts again with each version.

## Design

### 1. The rule set changes as a whole

An apply that changes rules creates **one** new version that holds the complete desired rule set, verifies it, and deploys it. It never calls the per-rule endpoints. This matches "an alias changes as a whole": a reorder or a replaced rule has no intermediate state, and a Terraform provider would model the rule set as one resource.

### 2. A file of its own (`prolexic.rules.v1`)

The rules live in their own reviewed file, beside the desired file and not inside it, so each file stays readable and each diff says what kind of change it is. (`prolexic.acl.v1` is already the `acl show` document.) One plan and one apply still cover both files (section 3).

```json
{
  "schema": "prolexic.rules.v1",
  "accountId": "…",
  "rules": [
    {"ipVersion": "V4", "text": "remark blocklist first"},
    {"ipVersion": "V4", "text": "deny ip block-v4 protected-dst", "comment": "SEC-101 blocklist"},
    {"ipVersion": "V4", "text": "permit tcp any 198.51.100.0/24 eq 443"},
    {"ipVersion": "V6", "text": "deny ipv6 block-v6 2001:db8::/48"}
  ]
}
```

- The file describes the whole rule set: a rule missing from it is a rule to remove, just as a missing entry is. Its `accountId` must match the desired file's.
- Order is evaluation order within each IP version. The index is the rule's position among rules of its IP version, so the file has no index to get wrong. The canonical form groups V4 before V6 and keeps each group's order.
- `remark` rules are rules: they keep their place and count toward indexes, and the diff shows them. (Today's role derivation skips them on read; that stays, since a remark names no alias.)
- The file carries no rule UUID, since live gives every rule a new one in every version, and `export` doesn't write one.
- Rule metadata (ticket, reason, added, expires) works like entry metadata: kept in the file, never sent. An `expires` on a rule warns, and `prune` doesn't touch rules.
- `validate` and `fmt` take either file and tell them apart by `schema`.

### 3. One plan, one apply, for both files

Nobody orchestrates two applies. CI runs the same three steps on every pull request, whichever file changed:

```
prolexic plan   --file desired.json --acl rules.json --out plan.json --format text
prolexic apply  --file desired.json --acl rules.json --plan plan.json
prolexic verify --plan plan.json
```

- **The plan has two parts:** the aliases (as today) and the ACL. A part with no changes does nothing and says so ("ACL: no changes"). Without `--acl`, the plan is what it is today, so an account that doesn't manage its rules is unaffected.
- **Apply is bound to both files.** One digest covers both parts, and the plan records the rules file's digest beside the desired file's. Apply refuses a plan with an ACL part unless it's given the same rules file, and refuses `--acl` with a plan made without it. Otherwise an apply without `--acl` would re-plan with no ACL part, find nothing to do and report success.
- **The ACL part is checked against the planned aliases, not the live ones,** so one pull request can add an alias and the rule that uses it. A rule may name an alias that exists live or that the alias part creates. Any other name is an error (`acl_unknown_alias`).
- **Every alias a desired rule names is pinned:** its active version (or "created by this plan") goes into the digest, whether or not the desired file manages it. Apply re-reads each one right before the deploy and refuses if it moved (exit 8). Otherwise another writer could activate own space into an alias the file doesn't manage, after the plan checked it, and the new deny rule would deploy over it.
- **Roles with `--acl` come from the desired rules.** An alias is deny-side when a desired rule denies with it as source, and a file `role` must match that (`role_mismatch` is judged against the desired rules). So a pull request that turns `permit X` into `deny X` changes `role` to `deny` in the same review, and the first plan after the apply agrees with it. The own-space checks run on the stricter side: an alias that either the deployed or the desired rules deny with is checked as deny, on its final entries (live, plus the alias part's changes). Without `--acl`, roles come from the deployed rules as today.
- **Own space is read once, for both parts:** live Analytics plus the desired file's `ownSpace`.
- **The account is checked before any ACL write,** as for an alias create: every editable alias the list shows must name the files' `accountId` (`account_mismatch`), and an account with no editable alias naming it can't take an ACL change (`account_unverified`). A rule set sent with credentials for another account would replace that account's firewall.

### 4. Plan (the ACL part)

- **Reads** production's version (deployment status, then the version) and diffs its rules against the file per IP version, as an ordered list diff keyed by IP version and position. The text shows rules added, removed and moved, each with its index before and after.
- **Pins in the digest:** the production version number, a hash of the desired rule set in canonical order, the diff, and each named alias's active version (section 3). A deployment by anyone between plan and apply moves production, and apply refuses (exit 8), like the alias conflict token.
- **Drafts.** NCF allows one draft per account, and a draft is someone's work:
  - **A draft this tool made,** whose description carries a plan digest and whose rules are exactly the desired ones, is adopted (`reuse`): a failed apply of ours left it behind. Like alias `reuse`, it isn't in the digest. Apply decides it afresh, so a retry with the reviewed plan works.
  - **Any other draft,** a clone of production included, is an error (`acl_draft_exists`) that names it with its author and description. The tool never fills, deprecates or deploys someone else's draft. Whoever owns it deploys or deprecates it in Control Center. On an account where Akamai staff make changes by case, that may mean asking them.
- **After a failed deployment:** when the newest `FAILED` version holds exactly the desired rules, the plan warns (`acl_failed_before`), so an operator doesn't re-run the reviewed plan and deploy the same failure again without knowing it.
- **Checks offline** (in `validate`):
  - text that doesn't parse (below), is blank or multi-line, or holds an invisible character;
  - the same text twice in one IP version;
  - an empty rule set;
  - an `ipVersion` that disagrees with the text (`V4` with an `ipv6` protocol or an IPv6 address);
  - a bogon prefix or a reserved AS number as a selector, the same lists the entry checks use (`INVALID_ASN` is a refusal).
- **Checks in the plan:**
  - **A deny rule must not block own space as its source** (invariant 5):
    - A literal source prefix that overlaps own space, or `ASN::` naming one of our ASNs, is an `own_space` error. Section 3 covers an alias source.
    - **`any` as a deny source needs an earlier permit.** `deny ip any <dest>` blocks our own addresses to that destination unless a rule before it lets them through. So it's allowed only when an earlier permit rule in the same IP version has own space as its source (literal prefixes, or a declared own-space alias) and covers the deny's destination and protocol. Otherwise it's `own_space_any`. This is the one check that reads rule order.
    - **An Akamai-managed alias as a deny source is a reviewed exception.** Its entries can't be checked: the tool never downloads them, and a threat list can run to hundreds of thousands. The plan warns `managed_alias_unchecked`, naming the alias, so approving the plan approves the exception.
    - **A hostname source on a deny rule is refused** (`rule_hostname_source`). It resolves later, to anything, so it can't be checked.
  - **Destinations must be the account's:**
    - A literal prefix must lie within one of the account's prefixes (`acl_destination_not_own`), as for a DIPA entry.
    - An alias destination must be a customer DIPA alias. Its entries are the account's because the alias part already checks DIPA entries (`dipa_not_own_space`). A SOURCE, BIG or Akamai-managed alias as a destination is an error.
    - An `any` destination is refused when Analytics reports no protected prefixes (`acl_any_destination`), as NCF would refuse it.
  - **The account's rule limit** comes from the same account-usage read as the alias limits (`aclRules`: limit, enabled, disabled). A rule set past it is an error (`acl_rule_limit`) before apply. Limits are read, never hard-coded: by default an account has 20 SOURCE, 20 DIPA and 10 BIG aliases, and an upgrade to 500 ACL rules doubles them.
  - **The removal threshold applies to rules** (10 per apply, raised with `--max-removals` as for entries).
  - **The transition window.** Apply puts the aliases in production before the rule set (section 5), so for 10 to 15 minutes the deployed rules act on the new entries. That is safe in one direction only. The plan evaluates the deployed rules against the new entries, and warns (`acl_transition_loosens`) when that middle state lets through something both the old state and the new one block. Two examples:
    - `permit X` becomes `deny X` while X gains entries: the old permit lets the new entries through until the new rules land.
    - A block moves from alias A to a literal rule, or to a new deny rule: between the two, nothing blocks it.

    The warning names the rule and the entries, and the reviewer decides whether to split the change into two pull requests. It's the rule-level form of `cross_alias_move`, whose text ("doesn't block until a rule does") changes when the rule is in the same plan. After a `FAILED` deployment the middle state stays, so the warning says that too.
- **Our own parser, strict.** The checks need each rule's action, protocol, source and destination. Live gives a parsed form only for rules it already has, so `internal/ncf` parses the rule grammar itself. A rule it can't read is an error until the parser learns that form. `make fuzz` covers it. For a rule live already has, the parse must agree with live's parsed form: a disagreement is a parser bug and a `rule_parse_mismatch` error, not something to guess around.
  - **The grammar is in login-only techdocs** (the "cloud firewall ACL syntax" and "ACL selector types" pages the spec links to). It goes in `spec/` like the API specs, and the parser is written from it, never from guesses. The parser isn't started until it's there. Live's rules name aliases bare. Whether a keyword such as `object-group` exists is for the grammar to say.
  - **Selectors** (from the spec): a literal address, a CIDR or a hostname; a customer alias; an Akamai-managed alias; `GEO::`; `ASN::`; and `any`.

### 5. Apply

The existing phases, with the ACL added:

1. **Phase 1:**
   1. The alias versions as today.
   2. The alias creates.
   3. If the rules changed: check that production is still the planned version and that no draft but ours exists. Create the draft (`deploy: false`), or adopt ours. Its description carries the apply's comment and the plan digest. Re-read it and compare it to the file.
   4. The BIG uploads.

   The draft comes after the creates, so a new alias the rules name exists, and before the BIG uploads, which are live on arrival. So a refusal the plan couldn't predict (`EXCEEDS_ACL_LIMIT` with a limit that changed, `ACL_RULES_CREATION_OR_UPDATE_NOT_ALLOWED`) stops the apply before anything is live.
2. **Phase 2:**
   1. Activate the alias versions.
   2. Wait for production, but only for the aliases the deployed rules already use: an alias no deployed rule uses never gets a production version.
   3. Re-read the draft (rules and description) and every named alias's active version. Any difference from what was planned and verified is a conflict (exit 8): NCF allows one draft, so a Control Center edit in this window would land in ours and deploy unreviewed.
   4. Deploy the draft. If the deploy is refused, roll back the alias activations (invariant 3). Deprecate the draft only if it's still a draft and still exactly ours. A draft someone else deployed or changed meanwhile is left alone, and the apply says so.
3. **Phase 3:** wait for the new ACL version to reach `PRODUCTION`, with a healthy, settled deployment (invariant 6), and for every alias the new rule set names to carry its active version in production. That includes aliases phase 2 couldn't wait for. A `FAILED` deployment exits 5.

- **Timeouts.** Each wait has its own budget: `--timeout` (default 15m) for the alias wait and `--acl-timeout` (default 30m, Akamai quotes 10 to 15 minutes) for the deployment. A phase 3 timeout doesn't say the deploy failed. It says the version is still `PROCESSING`, names it, and exits 5, so the operator watches it rather than re-running.
- **Never re-sent:** an ambiguous draft create is resolved by reading the draft back. Our description and the desired rules mean it landed. No draft means it didn't. Anything else is a conflict (exit 8). An ambiguous deploy is resolved from the version's state.
- **No automatic rollback of a deployed rule set.** NCF can't un-deploy. Going back means a new version with the old rules, which is a change of its own and should be reviewed. After a failed or unhealthy deployment, apply reports what production carries and exits 5. The aliases stay as applied, as "Rollback depth" already says, so the transition window stays open (section 4). The reviewed recovery is `git revert` and apply.
- **One apply at a time, across both files.** CI's lock covers every apply. An ACL deploy during another apply's production wait would make that wait report the other's deployment.

### 6. Other commands

- `export --acl rules.json` writes the production rule set as a `prolexic.rules.v1` file, next to the desired file `export` writes today.
- `verify --plan plan.json` also checks that production carries a version whose rules match the plan's hash. Its "still in production" check reads the desired rule set's references, not the plan-time `prodVersion`. An alias the last rule stopped using correctly leaves production, and one a new rule starts using must now be in it.
- **Drift** stays `plan --exit-code`: with `--acl`, rules changed outside `prolexic` show as a diff against the rules file, like changed entries. `status` takes no file and doesn't report it.
- `acl test --rules rules.json` (told apart from a text file by its schema) tests the proposed rule set. It needs credentials the analyzer accepts: a read key gets 403 and a write key may get 404, so a pull request build can't run it with the read key. The analyzer resolves alias names against live, so for a pull request that also changes or creates an alias, the test sees today's entries.
- MCP: `plan` takes the rules file too. There is still no apply tool.

## Before building: a fix in today's code

Rule identity is IP version and index together, but today's role derivation keys deployed rules by index alone (`ACLRule`, `RuleSet`, the deployed-rules read). With any V6 rule, two rules share an index, and every alias at that index is `role_unverified` or `dipa_unverified`. An alias's `aclRuleIndexes` are within its IP version, so the fix is to read rules with their IP version and resolve an alias's indexes in its own family. The account seen has V4 rules only, so nothing fails today. It's a fix of its own, before the ACL work builds on the same keys.

## Decided (2026-12-04)

- **A. Separate file, joint plan.** The rules go in `prolexic.rules.v1` (section 2). One plan and one apply cover both files, so CI runs the same steps whichever changed (section 3).
- **B. Our own strict parser,** written from the grammar techdocs (section 4).
- **C. A failed deployment is reported, exit 5.** Recovery is by revert, with no automatic redeploy.
- **D. Any draft the tool didn't make is refused and named,** clone of production or not. Only our own draft, from a failed apply, is adopted.
- **E. An Akamai-managed alias as a deny source is allowed with a warning** (`managed_alias_unchecked`): a reviewed exception to invariant 5, since its entries can't be checked.
- **F. `any` as a deny source needs an earlier permit** for own space to that destination (`own_space_any`).

## To verify live before building apply

Every one of these needs an account where an ACL change is acceptable. Control Center changes are the alternative.

- Whether live rewrites `aclText` (case, `host x` against `x/32`, spacing). If it does, the plan must compare normalised text, or every plan shows drift.
- What production and the draft hold after a `FAILED` deployment, presumably the previous version and no draft.
- How long a deployment takes, which sets `--acl-timeout`'s default.
- Whether a deployed version's rules can name an alias created minutes earlier.
- Whether a draft's description can be set at create time and survives the deploy, since adoption and ambiguity resolution both read it.
