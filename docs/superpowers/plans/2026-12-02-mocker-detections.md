# Mocker Detections and Flat CTI Fields Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make CTI enrichment easy to hunt on (flat `cti.match.*` fields, typed `threat.enrichments`, documented queries) and ship Terraform detection rules for Mocker's techniques, campaigns and CTI hits, with a coverage test that proves them.

**Architecture:** The `cti-enrich` ingest pipeline gains a flattening step and the `fluentd-cti` template types the new fields; CTI-dependent rules live in `examples/terraform/cti/rules.tf`. Behaviour rules live in a new, independent `examples/terraform/detections/` example that reads Mocker's native fields. A bash coverage script injects every Mocker campaign through Mocker's control API and scores alerts against `mocker.attack_id` ground truth.

**Tech Stack:** Elasticsearch/Kibana 9.5.0, elasticstack Terraform provider (`~> 0.11`, resolves 0.17.0) applied with OpenTofu `tofu`, ES ingest Painless, KQL/EQL/new_terms/threshold rules, bash + curl + jq, Mocker (`mocker inject <campaign> --speed N`).

**Spec:** `docs/superpowers/specs/2026-12-02-mocker-detections-design.md` (approved). Builds on `docs/superpowers/specs/2026-12-01-cti-enrichment-design.md`.

## Global Constraints

- **No cheating:** no rule query, sequence, threshold or variable default may reference `mocker.*`, `198.51.100.*`, the attacker AWS account (`999988887777` or whatever `attacker_aws_account_id` Mocker uses), or `attacker-controlled`/`attacker-exfil`. `mocker.attack_id` is used only by the coverage test, as ground truth.
- **Never block ingestion:** every pipeline change keeps the pipeline-level `on_failure`; mapping changes use dynamic templates or field types that can't reject a document (`ignore_malformed` for `ip`/numeric, `ignore_above` for keyword).
- Behaviour rules (`examples/terraform/detections/`) read Mocker's native fields (`eventSource`, `eventName`, `sourceIPAddress`, `userIdentity.*`, `requestParameters.*`, `verb`, `objectRef.*`, `sourceIPs`, `requestObject.*`, `id.orig_h`, `id.resp_h`, `id.resp_p`, `orig_bytes`) and must work without the CTI example applied.
- CTI rules live in `examples/terraform/cti/rules.tf` and use `cti.match.*`.
- Rule names: `Mocker - <technique name>`, `Mocker campaign - <campaign>`, `CTI - <what>`. Tags: `Mocker` on all Mocker rules, `CTI` on CTI rules, plus `terraform`. Every rule has an ATT&CK `threat` block where a technique fits.
- Rules query `fluentd-*`; Mocker indices are `fluentd-mocker-{aws-cloudtrail,k8s-audit,network-flow}-*`.
- Lab-specific values are Terraform variables with Mocker `org.yaml` defaults: `internal_cidrs = ["10.42.0.0/16"]`, `corporate_egress_ips = ["203.0.113.5"]`, `saas_ips = ["203.0.113.10","203.0.113.20","203.0.113.30"]`.
- Flat fields (all `keyword` arrays, deduplicated, except count): `cti.match.atomic`, `cti.match.field`, `cti.match.feed`, `cti.match.indicator_type`, `cti.match.confidence`, `cti.match.count` (integer).
- No secrets on argv; never commit `.env`, `certs/`, `secrets/`, `out/`, `*.tfstate`, `*.tfvars`, `provider.tf` in examples.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Live lab: running in `--cti yeti` mode with `examples/terraform/cti` applied (local state there). Do not run `./deploy.sh clean`. Mocker clone + venv: `/tmp/claude-1000/-home-thepicpixel-Documents-1-PROJECTS-Sparassidae/df855f6f-2717-4cff-b508-e73d1cb908ce/scratchpad/mocker` (start with `mocker start --org <org.yaml> --fluentd-url <lab fluentd http input>`; check README/deploy.sh for the input URL).

## Review Focus

1. **Older daily indices with text-mapped `threat.enrichments.*`** — rules and queries must use fields that exist with a usable type on both old and new indices, or rely only on `cti.match.*`; expect no rule execution errors from type conflicts. (Task 1 verifies via a live rule run over both index generations; Task 2's rules use only `cti.match.*`.)
2. **Fields that are `text` under dynamic mapping** (`eventName`, `userIdentity.userName`, `requestObject.spec.containers.image`, …) — EQL and new_terms fail or mis-match on `text`. Expected: Task 3 adds keyword dynamic templates for Mocker string fields on new indices; rules that must also work on today's index use `.keyword` where it exists. Verify with a live rule preview (`_preview` API) per rule with zero errors.
3. **Benign traffic that resembles attack steps** (benign `AssumeRole`, `GetObject`, `DescribeInstances`, internal flows) — expected zero alerts over a 30-minute benign-only run (Task 6).
4. **CloudTrail `sourceIPAddress` that is a hostname** (e.g. `ec2.amazonaws.com`) — IP-based conditions (CIDR checks on egress list) must not error or match on it (Task 3 tests with a hostname doc through rule preview).
5. **Rule re-runs / lookback overlap** — a campaign should produce one sequence alert, not one per rule run; use `from`/interval and alert suppression or rely on Kibana's dedup by sequence; the coverage test counts alerts per campaign and fails on >1 per sequence rule per injection (Task 6).

---

### Task 1: Flat `cti.match.*` fields and typed `threat.enrichments`

**Files:**
- Modify: `examples/terraform/cti/pipelines/cti-enrich.json`
- Modify: `examples/terraform/cti/fluentd_template.tf`
- Create: `examples/terraform/cti/test/cases/flat-fields-two-hits.json`, `flat-fields-miss.json`
- Modify: existing hit cases (`flow-hit.json`, `cloudtrail-hit.json`, `k8s-hit.json`) to also assert flat fields

**Interfaces:**
- Produces: on any event with ≥1 entry in `threat.enrichments`: `cti.match.atomic|field|feed|indicator_type|confidence` (deduplicated arrays of strings, sourced from `threat.enrichments[].matched.atomic`, `.matched.field`, `.feed.name`, `.indicator.type`, `.indicator.confidence`) and `cti.match.count` (= number of enrichment entries). Events without hits get no `cti` object (do not clobber an existing `cti` field written by something else other than `cti.match`).

- [ ] **Step 1: Write the failing simulate cases.** `flat-fields-two-hits.json`: a flow whose source and destination both match seeded indicators (reuse values the existing hit cases use) → expect `.cti.match.count == 2`, `(.cti.match.field | sort) == ["destination.ip","source.ip"]`, `.cti.match.feed | length == 1` (deduplicated). `flat-fields-miss.json`: no hit → expect `.cti == null`. Add `.cti.match.atomic == ["<ip>"]` to the three existing hit cases.
- [ ] **Step 2: Run** `ES_PASSWORD=… examples/terraform/cti/test/simulate.sh https://localhost:9200 certs/ca/ca.crt elastic` — expected: new assertions FAIL, old ones pass.
- [ ] **Step 3: Implement** a final Painless `script` processor in `cti-enrich.json` (after the existing enrichment steps, inside the same pipeline-level `on_failure`) that builds `cti.match.*` from `threat.enrichments`, skipping null values.
- [ ] **Step 4: Template:** in `fluentd_template.tf` add dynamic templates: `cti.match.count` → `integer` (`ignore_malformed`), `cti.match.*` → `keyword` (`ignore_above` 1024); `threat.enrichments.indicator.ip` → `ip` (`ignore_malformed`); `threat.enrichments.indicator.modified_at` → `date` (`ignore_malformed`); other `threat.enrichments.*` strings → `keyword`. Keep the existing `nested` template first-match order correct (more specific `path_match` before generic).
- [ ] **Step 5: Apply and re-run.** `cd examples/terraform/cti && tofu apply -auto-approve`, then simulate.sh — expected: all cases PASS (count printed).
- [ ] **Step 6: Live check on a new index.** Create a throwaway index `fluentd-cti-mapping-check-<date>`, index one hit doc through the default pipeline, `GET _mapping` → `cti.match.atomic` is `keyword`, `threat.enrichments.indicator.ip` is `ip`; delete the index. Run `cti_ip_match` preview (Kibana `POST /api/detection_engine/rules/preview`) over `now-1d` — no errors.
- [ ] **Step 7: Commit** `feat(cti): flat cti.match fields and typed enrichment mappings`.

### Task 2: Hunting queries and CTI-enrichment rules

**Files:**
- Modify: `examples/terraform/cti/rules.tf`
- Modify: `README.md` (new "Hunting enriched events" section in the CTI part)
- Modify: `examples/terraform/cti/README.md` (rule list)

**Interfaces:**
- Consumes: `cti.match.*` from Task 1.
- Produces: six `elasticstack_kibana_security_detection_rule` resources: `cti_outbound_flow`, `cti_sensitive_cloud_api`, `cti_k8s_api_access`, `cti_high_confidence`, `cti_new_user_from_listed_ip` (new_terms), `cti_then_data_movement` (EQL sequence). Logic per spec §2b table.

- [ ] **Step 1: Write the rules** per spec §2b. Constraints: interval `5m`, `from` `now-65m` like `cti_ip_match`; severity/risk: outbound and data-movement `high`/73, high-confidence `critical`/99, others `medium`/47; tags `["CTI","Mocker","terraform"]`; the sequence rule is `by` the CloudTrail user — flows have no user, so its "large outbound flow" branch is replaced by `PutBucketAcl`/`CopyObject`/`DeleteObject`/`PutObject` only (record this in the README); large-flow threshold is a variable `cti_large_flow_bytes` default `50000000`.
- [ ] **Step 2: `tofu validate` and `tofu apply`.** Expected: 6 added, 0 destroyed for existing resources.
- [ ] **Step 3: Preview each rule** (`POST /api/detection_engine/rules/preview`, `timeframeEnd` now, `invocationCount` 12 over 1 h) against current data with Mocker running and one `mocker inject iam-key-k8s-pivot-exfil --speed 10` injected first. Expected: zero errors/warnings per rule; outbound, sensitive-API, k8s and data-movement rules produce ≥1 preview alert; high-confidence produces 0 on YETI data (confidence "Not Specified") — note this in README.
- [ ] **Step 4: README hunting section:** KQL nested (`threat.enrichments : { matched.atomic : "…" }`, multi-condition same-entry form), KQL flat (`cti.match.field : "destination.ip"`), ES|QL (`FROM fluentd-* | WHERE cti.match.count > 0 | STATS events = COUNT(*) BY cti.match.atomic, cti.match.field`), and a note that indices created before the change lack `cti.match.*` and may show a type conflict on `threat.enrichments.*`. Every query in it is run once against the lab (KQL via `_search` with the equivalent query DSL or via Kibana `_preview`; ES|QL via `POST _query`) — expected non-error results.
- [ ] **Step 5: Commit** `feat(cti): CTI-enrichment detection rules and hunting queries`.

### Task 3: Detections example scaffold and CloudTrail technique rules

**Files:**
- Create: `examples/terraform/detections/{variables.tf,rules_cloudtrail.tf,README.md,.gitignore}`

**Interfaces:**
- Produces: variables `internal_cidrs`, `corporate_egress_ips`, `saas_ips` (list(string), defaults from Global Constraints).
- Decision (no new index template): a second `fluentd-*`/`fluentd-mocker-*` template would either lose or have to duplicate the CTI example's `index.default_pipeline`, and the two examples must stay independent. Rules therefore use the `<field>.keyword` subfields that default dynamic mapping already creates on old and new indices; booleans and numbers (`requestObject.spec.hostPID`, `orig_bytes`) are already typed correctly.
- Produces: technique rules for T1562.008, T1562.001, T1537, T1098.001, T1531, T1548.005, T1525, T1195.002, T1486, T1485, T1070.004, T1530, T1528, T1552.005 (CloudTrail half), T1078.004 — Terraform resource names `t<id with dots as _>_<short>` e.g. `t1562_008_stop_logging`.

- [ ] **Step 1: Inspect live events** for each technique: start Mocker, `mocker inject <campaign> --speed 10` for each campaign containing a CloudTrail technique, then `GET fluentd-mocker-aws-cloudtrail-*/_search?q=mocker.attack_id:<id>` to read exact field shapes and mapping types (`_mapping/field`). Also sample 30 min of benign events (`NOT mocker.attack_id:*`) and list distinct `eventName.keyword` + `eventSource.keyword` + `userIdentity.type.keyword` — this is the noise each rule must not match.
- [ ] **Step 2: Write the rules** per spec §2 technique table, choosing query/EQL/threshold per rule. Required specifics: T1485 is a `threshold` rule on `DeleteObject` grouped by `userIdentity.userName.keyword` (threshold chosen above the benign max observed in Step 1, documented); T1070.004 distinguishes log-bucket deletes by bucket name pattern only if the benign data shows no such deletes (else fold into T1485 and say so); T1078.004 is `GetCallerIdentity` where `sourceIPAddress` is not in `internal_cidrs` or `corporate_egress_ips` and not a hostname (render the KQL from variables); T1548.005 uses EQL with `requestParameters.userName.keyword == userIdentity.userName.keyword`. Each rule: interval `5m`, `from` `now-65m`, ATT&CK `threat` block, tags `["Mocker","terraform"]`.
- [ ] **Step 3: README** for the example: copy `provider.tf`/secrets the same way as the CTI example README does (link to it), apply, rule table (rule → ATT&CK → signal → why it doesn't fire on benign), variables, and that it needs no CTI example.
- [ ] **Step 4: Apply + preview every rule** over the last 1 h (after Step 1's injections). Expected: zero preview errors; each rule ≥1 alert whose source event's `mocker.attack_id` matches the rule's technique; 0 alerts on events without `mocker.attack_id`. Also preview with a hand-indexed CloudTrail doc whose `sourceIPAddress` is `ec2.amazonaws.com` calling `GetCallerIdentity` into a throwaway `fluentd-mocker-aws-cloudtrail-test` index → T1078.004 must not alert; delete the index.
- [ ] **Step 5: Commit** `feat(detections): CloudTrail technique rules for Mocker`.

### Task 4: Kubernetes and network-flow technique rules

**Files:**
- Create: `examples/terraform/detections/rules_k8s.tf`, `examples/terraform/detections/rules_network.tf`
- Modify: `examples/terraform/detections/README.md`, `variables.tf`

**Interfaces:**
- Consumes: variables from Task 3.
- Produces: rules T1610 (pod create with `requestObject.spec.hostPID: true` or privileged container), T1496 (pod create with image matching a variable list `miner_image_patterns` default `["*xmrig*","*minerd*","*cpuminer*"]` OR container CPU limit ≥ variable `suspicious_cpu_limit` — choose a representation that works on the live mapping; document), T1041 (flow from an internal source to a destination outside `internal_cidrs`/`saas_ips` with `orig_bytes` ≥ variable `large_flow_bytes` default `50000000`), T1552.005 network half (flow to `169.254.169.254` from a non-node source if benign data has IMDS traffic, else any flow to it — decide from Step 1 data and document).

- [ ] **Step 1: Inspect live k8s and flow events** (attack and benign) as in Task 3 Step 1.
- [ ] **Step 2: Write the rules.**
- [ ] **Step 3: Apply + preview** — same expectations as Task 3 Step 4.
- [ ] **Step 4: Commit** `feat(detections): Kubernetes and network technique rules`.

### Task 5: Campaign sequence rules

**Files:**
- Create: `examples/terraform/detections/rules_campaigns.tf`
- Modify: `examples/terraform/detections/README.md`

**Interfaces:**
- Produces: one EQL `sequence` rule per campaign with ≥2 distinguishable steps, resource names `campaign_<name with - as _>`, name `Mocker campaign - <campaign>`, severity `critical`, risk 90, `maxspan` set from Mocker's inter-step delay (default 10 s per step at speed 1) with margin, e.g. `30m`.

- [ ] **Step 1: Decide per campaign** which steps are distinguishable (reuse Task 3/4 rule conditions), and the join key: `by userIdentity.userName.keyword` for CloudTrail-only chains; for chains crossing CloudTrail → k8s → flow, join on IP is impossible without the CTI normalizers (flow attacker IP is `id.resp_h`, CloudTrail is `sourceIPAddress`, k8s `sourceIPs`) — use EQL field-name-agnostic joins only if supported (`by` with different fields per sequence step is supported: `[a] by f1 [b] by f2`). Record in the README a table: campaign → steps used → join → or "not covered: <reason>".
- [ ] **Step 2: Write the rules.** Use `.keyword` subfields for `by`; IP joins use `sourceIPAddress.keyword` / `sourceIPs.keyword` / `id.resp_h` as mapped (check type; an `ip`-typed field and a keyword can't join — pick consistent types and document).
- [ ] **Step 3: Apply, inject each covered campaign at `--speed 10`, preview each rule.** Expected: each sequence rule alerts exactly once for its own campaign injection and 0 for other campaigns' injections (where step sets overlap — e.g. iam-key-k8s-pivot-exfil vs eks-cryptojacking — document expected cross-fires instead of 0 if they're unavoidable and real subsets).
- [ ] **Step 4: Commit** `feat(detections): campaign sequence rules`.

### Task 6: Coverage test and live verification

**Files:**
- Create: `examples/terraform/detections/test/coverage.sh`, `examples/terraform/detections/test/expected.json`
- Modify: `examples/terraform/detections/README.md`, `README.md` (pointer to detections example in the root README)

**Interfaces:**
- Consumes: all rules (Tasks 2-5), Mocker control API (`mocker inject <campaign> --speed <n> --control-port <p>`), Kibana alerts index `.alerts-security.alerts-default`.
- Produces: `coverage.sh` with usage `ES_PASSWORD=… coverage.sh ES_URL CA USER --mocker <path to mocker bin> [--speed N] [--benign-minutes M] [--campaigns a,b]` (credentials via curl config file, as `simulate.sh` does). `expected.json`: `{ "techniques": {"<attack_id>": ["<rule name>", ...]}, "campaigns": {"<campaign>": "<sequence rule name>|null"}, "cti_rules": ["<rule name>", ...] }`.

- [ ] **Step 1: Write `coverage.sh`:**
  1. record start time T0; inject each campaign (sequentially, `--speed` default 10);
  2. wait until the next two rule intervals have passed (poll `GET .alerts-security.alerts-default/_count` with `@timestamp >= T0` until stable for 6 min, max 20 min);
  3. for each alert since T0: resolve its source docs via `kibana.alert.ancestors.id`/`index` (or `kibana.alert.original_event`/the rule's source fields; for sequence and threshold rules use the building-block/ancestor docs) and read their `mocker.attack_id`;
  4. print a matrix technique × rule (✓/✗ vs `expected.json`), campaign × sequence rule, CTI rule hit list, and a false-positive list (alerts with no ancestor carrying `mocker.attack_id`);
  5. if `--benign-minutes M` > 0: after scoring, record T1, wait M minutes with no injections, wait one more interval, count alerts with `@timestamp >= T1` from Mocker/CTI rules → must be 0;
  6. exit 0 only if every expected cell is ✓, every sequence rule fired exactly once for its campaign, every CTI rule fired at least once, and there are 0 false positives.
- [ ] **Step 2: Fill `expected.json`** from the rule tables in Tasks 2-5 READMEs.
- [ ] **Step 3: Run the full test against the lab** (`--speed 10 --benign-minutes 30`, Mocker running with default benign rate, CTI seeded with `./deploy.sh cti-seed --mocker-org <org.yaml>` beforehand). Expected: exit 0; paste the matrix into the report. On a ✗ or FP, fix the rule in its file (this task owns rule fixes found here) and rerun.
- [ ] **Step 4: README:** how to run it, what it checks, typical runtime, and the root README pointer.
- [ ] **Step 5: Commit** `test(detections): campaign coverage test`. Leave the lab in yeti mode with both examples applied and Mocker stopped.
