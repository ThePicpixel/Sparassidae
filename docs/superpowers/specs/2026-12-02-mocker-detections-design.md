# Mocker campaign detections and flat CTI fields — design

Date: 2026-12-02
Status: approved 2026-12-02
Builds on: `2026-12-01-cti-enrichment-design.md` (merged)

## Intent

Two follow-ups after using the CTI enrichment in the lab:

1. **Enrichment is awkward to use.** `threat.enrichments` is `nested`, so
   Discover can't show it as columns, ES|QL and Lens can't read it at all, and
   its subfields got dynamic `text` + `.keyword` mappings. Analysts need flat,
   correctly typed fields and documented example queries.
2. **No behavioural detections.** The only rule today is the CTI
   indicator-match rule. The lab should also ship Terraform-managed rules that
   detect the attacker behaviour in Mocker's nine campaigns, so it teaches
   both IOC matching and behaviour-based detection.

## Goals

- Flat, keyword-typed copies of the enrichment hits on every enriched event,
  usable as Discover columns, in ES|QL and in Lens. `threat.enrichments`
  stays as-is (ECS), with proper mappings for its subfields.
- README section with example queries: KQL nested syntax, KQL on the flat
  fields, ES|QL on the flat fields.
- One detection rule per distinguishable ATT&CK technique Mocker emits,
  mapped to ATT&CK (tactic + technique) in the rule.
- EQL sequence rules for the campaigns whose steps can be told apart from
  Mocker's benign noise; one alert per detected campaign.
- A repeatable coverage test: inject each campaign, check which rules fired
  against Mocker's ground truth, and measure false positives on benign noise.

## Non-goals

- Detections for techniques that look identical to benign traffic and have no
  context to separate them (they are covered by the CTI indicator-match rule
  or by the campaign sequences).
- Rules for non-Mocker log sources.
- Changing Mocker.

## Anti-goals

- **No cheating:** rules never key on `mocker.*` (e.g. `mocker.synthetic`,
  `mocker.attack_id`) or on hard-coded attacker values (`198.51.100.0/24`,
  attacker account `999988887777`, `attacker-controlled`). Rules must detect
  the behaviour. `mocker.attack_id` is used only by the test harness, as
  ground truth.
- Mapping changes must not make any document rejectable (the
  never-block-ingestion rule from the CTI design still holds).

## Constraints

- Terraform owns rules, templates and pipelines (existing split).
- Mocker's events arrive in native formats with dynamic mappings
  (`text` + `.keyword`); EQL needs keyword fields, so rules use `.keyword`
  subfields where required, or the builder adds keyword mappings for the
  Mocker fields the rules use through the `fluentd-*` template.
- Rules run against `fluentd-*` (Mocker indices are
  `fluentd-mocker-{aws-cloudtrail,k8s-audit,network-flow}-*`).
- Lab-specific values a real rule needs (e.g. the corporate egress IPs for an
  "API call from unexpected IP" rule) come from Terraform variables, with
  Mocker's `org.yaml` values as the example defaults, not hard-coded.

## Approaches considered

| | Rule shape | Trade-off |
|---|---|---|
| 1 | One rule per technique | Realistic, catches partial attacks, ATT&CK-mapped; no campaign view |
| 2 | One EQL sequence per campaign | One alert per campaign; misses partial campaigns |
| **3 (chosen)** | Technique rules + sequence rules for distinguishable campaigns | Teaches both; more rules to maintain |

Chosen by the user: **3**, plus the flat fields.

## Design

### 1. Flat enrichment fields (`examples/terraform/cti/`)

The `cti-enrich` script additionally writes, for all hits on the event:

| Field | Type | Content |
|---|---|---|
| `cti.match.atomic` | keyword (array) | matched values, e.g. `198.51.100.23` |
| `cti.match.field` | keyword (array) | event fields that matched, e.g. `destination.ip` |
| `cti.match.feed` | keyword (array) | `opencti` / `yeti` |
| `cti.match.indicator_type` | keyword (array) | `ipv4-addr`, `domain-name`, … |
| `cti.match.confidence` | keyword (array) | `High`, `Not Specified`, … |
| `cti.match.count` | integer | number of hits |

Arrays are deduplicated. The `fluentd-cti` template maps these explicitly,
and maps `threat.enrichments.*` subfields properly (`indicator.ip` as `ip`,
the rest `keyword`, dates as `date`) instead of dynamic text. New mappings
apply from the next daily index. Simulate cases extend to assert the flat
fields.

### 2. Detection rules (`examples/terraform/detections/`, new)

A separate example directory with its own README, so behavioural detections
don't depend on the CTI example (same provider files, same copy-and-apply
flow). Rule naming: `Mocker - <technique name>` for technique rules,
`Mocker campaign - <campaign>` for sequences; all tagged `Mocker` and with
ATT&CK `threat` blocks.

**Technique rules** (query or EQL; the builder picks per rule). Starting
list, from Mocker's technique code — the builder confirms each signal against
live events and drops or adapts any that also fire on benign noise:

| ATT&CK | Signal |
|---|---|
| T1562.008 | CloudTrail `StopLogging` / `DeleteTrail` |
| T1562.001 | GuardDuty `UpdateDetector` with `enable: false` / `DeleteDetector` |
| T1537 | S3 `PutBucketAcl` granting to a `CanonicalUser` |
| T1098.001 | IAM `CreateAccessKey` |
| T1531 | IAM `DeleteAccessKey` |
| T1548.005 | IAM `PutUserPolicy` where the target user is the caller |
| T1525 | Lambda `UpdateFunctionCode*` |
| T1195.002 | CodeBuild `UpdateProject` changing the source location |
| T1486 | S3 `CopyObject` with SSE-C headers |
| T1485 / T1070.004 | burst of S3 `DeleteObject` by one user (threshold); log-bucket deletes as their own rule if distinguishable |
| T1530 | S3 `ListObjectVersions` followed by `GetObject`s |
| T1528 | STS `AssumeRole` into an EKS admin role |
| T1552.005 | instance-role credentials (`AssumedRole` with an instance ARN) used from a non-internal IP; flow to `169.254.169.254` |
| T1610 | k8s pod create with `hostPID: true` or privileged settings |
| T1496 | k8s pod create with a known miner image or very high CPU limits |
| T1041 | very large outbound flow to an external address |
| T1078.004 | `GetCallerIdentity` from an IP outside the corporate egress list (variable) |

T1580 (discovery calls) and T1190 (inbound flow to :8080) look like benign
traffic on their own: they only appear inside campaign sequences, or are
covered by the CTI indicator-match rule.

**Campaign sequence rules** (EQL `sequence` with `maxspan`), correlating
steps by the attacker's IP (`source.ip`, and `destination.ip` for exfil
flows) and/or `userIdentity.userName`. One per campaign where at least two
steps are distinguishable; the builder documents any campaign left out and
why. Campaigns: iam-key-k8s-pivot-exfil, logging-disabled-exfil,
post-incident-cleanup, s3-ransomware, iam-privesc-chain, imds-ssrf-privesc,
eks-cryptojacking, cicd-supply-chain, lambda-backdoor-persistence.

### 2b. CTI-enrichment rules (`examples/terraform/cti/rules.tf`)

Added by the user at approval: rules that use the enrichment itself, next to
the existing `cti_ip_match` indicator-match rule. They live in the CTI
example because they need its pipeline and `cti.match.*` fields. They query
the flat fields (`cti.match.*`) plus native Mocker fields, and are named
`CTI - <what>`:

| Rule | Type | Logic |
|---|---|---|
| Outbound connection to a CTI-listed address | query | flow where `cti.match.field : "destination.ip"` (internal host talking out to a known-bad IP — higher severity than inbound) |
| Sensitive cloud API call from a CTI-listed IP | query | CloudTrail with `cti.match.field : "source.ip"` and `eventSource` in IAM / STS / CloudTrail / GuardDuty / S3 write calls |
| Kubernetes API access from a CTI-listed IP | query | k8s audit with `cti.match.field : "source.ip"`, any allowed verb |
| High-confidence indicator hit | query | `cti.match.confidence : "High"`; severity critical |
| First activity of a user from a CTI-listed IP | new_terms | CloudTrail with any `cti.match`, new term `userIdentity.userName` + `cti.match.atomic` |
| CTI-listed IP followed by data movement | EQL sequence | by `userIdentity.userName`, maxspan 30m: an event with a `cti.match`, then an S3 `PutBucketAcl` / `CopyObject` / `DeleteObject` or a large outbound flow |

Each carries an ATT&CK mapping where one fits, plus tags `CTI` and `Mocker`. The
coverage test (below) includes them; with the seeded attacker IPs, each fires on
at least one campaign, and none fires on benign traffic (Mocker's benign
traffic never uses an indicator IP).

### 3. Coverage test (`examples/terraform/detections/test/`)

A script that, against the running lab:

1. injects each of the nine Mocker campaigns (`mocker inject <name>`);
2. waits for the rules to run;
3. reports a matrix: for each `mocker.attack_id` in the injected events,
   which rule(s) alerted; for each campaign, whether its sequence rule
   fired;
4. reports false positives: alerts whose source events carry no
   `mocker.attack_id` after a benign-only period.

Pass criteria: every technique in the rule table above alerts; every CTI
rule fires on at least one campaign; every
sequence rule fires for its own campaign; zero false positives over a
30-minute benign-only run.

### 4. Docs

- Root README: a "Hunting enriched events" section with the example queries
  (KQL nested, KQL flat, ES|QL flat).
- `examples/terraform/detections/README.md`: apply flow, rule list with
  ATT&CK mapping, how to run the coverage test, the variables.

## Calls I made (correct any)

- Flat fields hold all hits as arrays, not just the first.
- Detections go in a new `examples/terraform/detections/` directory, not in
  the CTI example.
- Rule thresholds/windows and the exact query per rule are the builder's,
  validated by the coverage test.
- Corporate egress IPs and similar lab-specific values are Terraform
  variables with Mocker's `org.yaml` defaults (`internal_cidr`
  `10.42.0.0/16`, `corporate_egress_ips` `203.0.113.5`, `saas_ips`).
- Detection rules use Mocker's **native** fields (`sourceIPAddress`,
  `userIdentity.*`, `sourceIPs`, `id.orig_h` / `id.resp_h`, `objectRef.*`),
  not the `source.ip` / `destination.ip` copies made by the CTI normalizers,
  so `examples/terraform/detections/` works without the CTI example applied.
- Template mapping changes apply to new daily indices only. Until yesterday's
  indices age out, the data view may show a type conflict on
  `threat.enrichments.*` subfields; the README says so. The flat `cti.match.*`
  fields are new, so they have no conflict.
- The coverage test injects with `mocker inject <campaign>` against the
  running Mocker, and maps alerts to ground truth through the alert's source
  documents (`kibana.alert.ancestors`) and their `mocker.attack_id`.

## Left to the builder

- Query vs EQL vs threshold per technique rule; exact field names after
  checking live mappings.
- Whether to add keyword mappings for Mocker fields to the `fluentd-*`
  template or use `.keyword` subfields.
- Which campaigns get sequence rules (≥2 distinguishable steps), with the
  reason for any left out.
