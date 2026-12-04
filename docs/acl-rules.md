# ACL rules as desired state

Status: design agreed (decisions below); nothing built yet. Once it's built, the decisions move into `design.md` and this file goes.

Today `prolexic` manages alias entries and only reads the ACL. No Terraform provider covers Prolexic, so the ACL rules themselves are changed by hand in Control Center, with no review, plan or record. This extends `plan` and `apply` to the rules, through a file of their own but the same plan and apply, keeping every write-path invariant in `AGENTS.md`.

## What NCF v2 offers

From the login-only v2 spec (`spec/ncf-v2/`), in our words:

- **Versions.** List, read, create (as a draft, `CONFIGURATION`, or deployed in the same request), replace a draft's whole rule set, clone a version into a new draft, and move a draft to `DEPLOYED` or `DEPRECATED`. States only go forward: `CONFIGURATION` → `DEPLOYED` → `DEPRECATED`. Deployment then reports `PROCESSING`, then `PRODUCTION` or `FAILED`.
- **One draft per account.** A create while a draft exists is refused (`CONFIGURATION_VERSION_EXISTS`), and so is a clone. A create whose rules match an existing draft's is refused too (`ALREADY_EXISTS`).
- **Rules.** Each has `aclText`, an optional `comment`, an `ipVersion` and an `index`. Indexes count separately per IP version, from 1, without duplicates. Each rule has a `ruleUuid`, and rule hits are keyed by it. There are also per-rule create, update and delete calls on the draft.
- **Refusals the server makes at write time** (each one a failed apply unless the plan catches it first):
  - `INVALID_ACL_TEXT`;
  - `DUPLICATE_ACL_TEXT`, the same text twice in one IP version;
  - `EXCEEDS_ACL_LIMIT`, a per-account rule limit;
  - `ANY_DESTINATION_NOT_ALLOWED`;
  - `DESTINATION_NOT_ALLOWED`, a destination prefix that isn't the account's;
  - `INVALID_ASN`;
  - `ACL_RULES_CREATION_OR_UPDATE_NOT_ALLOWED`, an account barred from rule changes.

## Design

### 1. The rule set changes as a whole

An apply that changes rules creates **one** new version that holds the complete desired rule set, verifies it, and deploys it. It never calls the per-rule endpoints. This matches "an alias changes as a whole": a reorder or a replaced rule has no intermediate state, and a Terraform provider would model the rule set as one resource.

### 2. A file of its own (`prolexic.rules.v1`)

The rules live in their own reviewed file, beside the desired file and not inside it, so each file stays readable and each diff says what kind of change it is. One plan and one apply still cover both files (section 3).

```json
{
  "schema": "prolexic.rules.v1",
  "accountId": "…",
  "rules": [
    {"ipVersion": "V4", "text": "deny ip object-group block-v4 any", "comment": "SEC-101 blocklist"},
    {"ipVersion": "V4", "text": "permit tcp any 198.51.100.0/24 eq 443"},
    {"ipVersion": "V6", "text": "deny ipv6 any 2001:db8::/32"}
  ]
}
```

- The file describes the whole rule set: a rule missing from it is a rule to remove, just as a missing entry is. Its `accountId` must match the desired file's.
- Order is evaluation order within each IP version. The index is the rule's position among rules of its IP version, so the file has no index to get wrong. The canonical form groups V4 before V6 and keeps each group's order.
- The file carries no rule UUID. Live gives every rule a new UUID in every version: an untouched clone of production had the same text and comment but a new UUID (seen 2026-12-04). Rule hits are keyed by UUID, so their history starts again with each version whatever the file says.
- Rule metadata (ticket, reason, added, expires) works like entry metadata: kept in the file, never sent. An `expires` on a rule warns, and `prune` doesn't touch rules.
- `validate` and `fmt` take either file and tell them apart by `schema`.

### 3. One plan, one apply, for both files

Nobody orchestrates two applies. CI runs the same three steps on every pull request, whichever file changed:

```
prolexic plan --file desired.json --acl acl.json --out plan.json --format text
prolexic apply --plan plan.json
prolexic verify --plan plan.json
```

- **The plan has two parts:** the aliases (as today) and the ACL. A part with no changes does nothing and says so ("ACL: no changes"). Without `--acl`, the plan is what it is today, so an account that doesn't manage its rules is unaffected. One digest covers both parts, so apply writes only the reviewed pair.
- **The ACL part is checked against the planned aliases, not the live ones.** So one pull request can add an alias and the rule that uses it:
  - A rule may name an alias that exists live or that the alias part creates. Any other name is an error (`acl_unknown_alias`).
  - **Roles come from both rule sets.** An alias counts as deny-side when either the deployed or the desired rules deny with it, so a rule change can't relax the checks during the switch. In particular, an alias a deployed rule permits with, which a desired rule starts denying with, is own-space checked on its final entries (live entries plus the alias part's changes). This is invariant 5 across the two files.
  - Own space is read once, for both parts: live Analytics plus the desired file's `ownSpace`.
- **Apply goes aliases first, then the rule set,** so a rule never runs against an alias's old entries or an alias that doesn't exist yet (section 5).

### 4. Plan (the ACL part)

- **Reads** production's version (deployment status, then the version) and diffs its rules against the file per IP version, as an ordered list diff. The text shows rules added, removed and moved, each with its index before and after.
- **Pins in the digest:** the production version number, a hash of the desired rule set in canonical order, and the diff. A deployment by anyone between plan and apply moves production, and apply refuses (exit 8), like the alias conflict token.
- **The draft is usually there already.** After a deployment, live leaves a clone of production open as a draft (seen 2026-12-04: the draft was created in the same second as the production version, with the same rules). NCF allows one draft, so the plan reads it:
  - **An untouched clone,** whose rules (text, comment, IP version and order) equal production's, is nobody's work. The plan names it (`draft: N, clone of production`), and apply replaces its rule set and description (the update a draft allows) instead of creating a version. Its number and its rule hash are pinned in the digest, so a draft someone started editing after the plan is a conflict (exit 8).
  - **A draft holding exactly the desired rules,** which a failed apply of ours left behind, is adopted (`reuse`), as alias versions are.
  - **Any other draft** is someone's unfinished change: an error (`acl_draft_exists`) that names it. The tool never deprecates or overwrites it.
- **Checks offline** (in `validate`): text that doesn't parse (below), blank or multi-line text, invisible characters, the same text twice in one IP version, and an empty rule set.
- **Checks in the plan:**
  - **A deny rule must not block own space as its source.** A literal source prefix that overlaps own space, or `ASN::` naming one of our ASNs, is an `own_space` error. Section 3 covers an alias source. `any` as a deny source is allowed: "deny everything else to this destination" is a normal last rule.
  - **Destinations must be the account's** (like `dipa_not_own_space`), so a refused destination is caught before apply.
  - **The removal threshold applies to rules** (10 per apply, raised with `--max-removals` as for entries).
  - **The account's rule limit** comes from the same account-usage read as the alias limits (`aclRules`: limit, enabled, disabled). A rule set past it is an error (`acl_rule_limit`) before apply, so `EXCEEDS_ACL_LIMIT` never reaches a write. Limits are read, never hard-coded: by default an account has 20 SOURCE, 20 DIPA and 10 BIG aliases, and an upgrade to 500 ACL rules doubles them.
- **Our own parser, strict.** The checks need each rule's action, protocol, source and destination. Live gives a parsed form only for rules it already has, so `internal/ncf` parses the rule grammar itself. A rule it can't read is an error until the parser learns that form. It starts from the forms the live rule sets use, and `make fuzz` covers it. For a rule live already has, its parse must agree with live's parsed form: a disagreement is a parser bug and a `rule_parse_mismatch` error, not something to guess around.
  - **The grammar is in login-only techdocs** (the "cloud firewall ACL syntax" and "ACL selector types" pages the spec links to). It goes in `spec/` like the API specs, and the parser is written from it, never from guesses. The parser isn't started until it's there.
  - **Selectors** (from the spec): a literal address, a CIDR or a **hostname**; a customer alias; an Akamai-managed alias; `GEO::`; `ASN::`; and `any`. A hostname can't be own-space checked offline (it resolves later, to anything), so a deny rule with a hostname source is refused (`rule_hostname_source`).
  - **The analyzer can cross-check, where it answers.** Its response classifies each matched selector and expands it to CIDRs. That doesn't replace the parser (it reports only the selectors a packet matched, and it answers 404 on the account seen so far), but `acl test` against a new rule can confirm the parse.

### 5. Apply

The existing phases, with the ACL added to each:

1. **Phase 1:** the alias steps as today (versions, then creates, then BIG uploads). Then, if the rules changed: check that production and the draft are still as planned. Then fill the draft: replace the untouched clone's rules, or create a draft when there is none (`deploy: false`). Either way the description carries the apply's comment and the plan digest. Re-read the draft and compare it to the file. A new alias the rules name exists by now.
2. **Phase 2:** activate the alias versions and wait until they're in production. Then move the draft to `DEPLOYED`. If that's refused, roll back the alias activations (invariant 3: nothing stays activated unless everything did) and deprecate **our** draft.
3. **Phase 3:** wait for the new ACL version to reach `PRODUCTION`, with a healthy, settled deployment (invariant 6). A `FAILED` deployment exits 5.

- Waiting for the aliases before deploying the rules makes the apply longer. It means a new deny rule never matches an alias's old entries, and a new permit never opens before the alias it narrows is live.
- **Never re-sent:** an ambiguous draft create or replacement is resolved by reading the draft back. Our description and the desired rules mean it landed. The planned state (no draft, or the untouched clone) means it didn't. Anything else is a conflict (exit 8). An ambiguous deploy is resolved from the version's state.
- **No automatic rollback of a deployed rule set.** NCF can't un-deploy. Going back means a new version with the old rules, which is a change of its own and should be reviewed. After a failed or unhealthy deployment, apply reports what production carries and exits 5. The aliases stay as applied, as "Rollback depth" already says. The reviewed recovery is `git revert` and apply.

### 6. Other commands

- `export --acl acl.json` writes the production rule set (with UUIDs) as a `prolexic.rules.v1` file, next to the desired file `export` writes today.
- `verify --plan plan.json` also checks that production carries a version whose rules match the plan's hash.
- `status` and the drift check report rules changed outside `prolexic`.
- `acl test --rules` can take the ACL file (`--rules acl.json`, told apart from a text file by its schema), so a pull request can test the rule set it proposes.
- MCP: `plan` takes the ACL file too. There is still no apply tool.

## Decided (2026-12-04)

- **A. Separate file, joint plan.** The rules go in `prolexic.rules.v1` (section 2). One plan and one apply cover both files, so CI runs the same steps whichever changed (section 3).
- **B. Our own strict parser** (section 4).
- **C. A failed deployment is reported, exit 5.** Recovery is by revert, with no automatic redeploy.
- **D. Someone else's draft is refused and named.** A draft of ours with exactly the desired rules is adopted. Amended after the live read: the untouched clone live leaves after every deployment is not someone's work, and apply fills it (section 4).

## To verify live before building apply

Every one of these needs an account where an ACL change is acceptable. Control Center changes are the alternative.

- Whether live rewrites `aclText` (case, `host x` against `x/32`, spacing). If it does, the plan must compare normalised text, or every plan shows drift.
- What production carries after a `FAILED` deployment, presumably the previous version.
- How long a deployment takes, which sets the production wait's timeout.
- Whether a deployed version's rules can name an alias created minutes earlier.
- Whether a deployment through the API also leaves a clone of production as a draft, as the one seen did. If it doesn't, there is only the Control Center habit to rely on, and both paths (fill the clone, create a draft) need testing.
