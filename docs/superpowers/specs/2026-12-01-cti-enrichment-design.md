# CTI enrichment for the Elastic lab — design

Date: 2026-12-01
Status: draft, awaiting approval

## Intent

Add cyber threat intelligence to the lab so that logs arriving through Fluentd
can be checked against indicators (IPs, domains, URLs, file hashes) held in a
CTI platform. The point is twofold:

1. **Hunting in Discover** — matching events carry the matching indicator on
   the document itself, so `threat.enrichments: *` is a filter you can type.
2. **Detection-as-Code** — the same indicators are queryable by Kibana
   indicator-match rules, written and deployed with Terraform like the rest of
   the lab's detections.

The lab's log source today is [Mocker](https://github.com/ThePicpixel/Mocker),
which posts native-format events to Fluentd's HTTP input under the tags
`mocker-aws-cloudtrail`, `mocker-k8s-audit` and `mocker-network-flow`. These
land in `fluentd-<tag>-YYYY.MM.DD`.

## Goals

- One indicator store in Elasticsearch (`ti-indicators`, ECS
  `threat.indicator.*`) that both enrichment and detection rules read.
- Platform-agnostic: OpenCTI or YETI can feed it, bundled or external.
- Bundled platform is **optional**: `./deploy.sh up` with no CTI flag behaves
  exactly as today.
- Mocker events are normalized to ECS enough (IP fields) that enrichment and
  indicator-match rules fire on them.
- An end-to-end lab loop: seed Mocker's attacker indicators into the CTI
  platform → sync → inject a Mocker campaign → see enriched events in Discover
  and alerts from a Terraform-managed indicator-match rule.

## Non-goals

- Full ECS mapping of Mocker sources. Only the fields enrichment needs
  (IPs, plus ports for flows) are copied; native fields stay as they are.
- Matching on IOC types Mocker doesn't currently emit in a usable field
  (container images, git repo URLs, AWS account IDs). The enrich policies
  cover domain/URL/hash generically so future sources work, but no Mocker
  mapping is written for them.
- CIDR-range indicators. v1 matches exact IPs only.
- Pushing sightings back to the CTI platform.
- Managing Elastic Agent/Fleet.

## Anti-goals

- **Enrichment must never block or drop ingestion.** A missing enrich index,
  a pipeline error or a down CTI platform must leave logs flowing unenriched.
  Fluentd's buffer retries forever, so a rejected bulk request would stall the
  whole pipeline — that is the failure to design against.
- No CTI platform shares `es01`. Log data and platform storage stay separate.
- No new secrets in `docker-compose.yml` or on the host process table beyond
  what the existing pattern already accepts.

## Constraints

- Existing ownership split stays: `deploy.sh` owns accounts, certs, secrets
  and container wiring; **Terraform owns index templates, ILM, ingest
  pipelines, enrich policies and rules.**
- Podman and Docker both supported (`detect_engine` in `deploy.sh`).
- Fluentd config does not change; enrichment attaches through the index
  template's `index.default_pipeline`.
- Mocker's attacker IPs come from RFC 5737 `198.51.100.0/24`
  (`org.yaml: network.attacker_ips`). No real feed will ever contain them, so
  the lab loop needs a seeding step.

## Approaches considered

| | How indicators reach ES | Trade-off |
|---|---|---|
| A | Elastic's `ti_opencti` integration via Elastic Agent + Fleet | Maintained by Elastic, ECS-mapped, but adds Fleet Server + Agent and supports OpenCTI only |
| **B (chosen)** | Our own `cti-sync` puller with one adapter per platform | One small container, OpenCTI and YETI interchangeable; we own a few hundred lines of mapping code |
| C | OpenCTI's Elastic stream connector pushes into ES | No puller, but OpenCTI-only with a non-standard document shape |

Chosen: **B**, because it is the only option that makes OpenCTI and YETI
interchangeable behind one index, which is what "optional bundled platform,
or point at an external one" requires.

Platform deployment chosen: **bundled but optional** (`--cti opencti|yeti`),
or external via URL + token.

## Design

### Components

```
 Mocker ──HTTP──▶ Fluentd ──bulk──▶ es01: fluentd-* index
                                       │ index.default_pipeline = cti-enrich
                                       ▼
                         ┌── cti-normalize-<source> (copy native → ECS IPs)
                         └── enrich processors (ti-ip, ti-domain, ti-url, ti-hash)
                                       ▲  enrich indices
                                       │
 OpenCTI / YETI ◀──API── cti-sync ──▶ es01: ti-indicators ── _execute policies
                                       ▲
                    Kibana indicator-match rules (Terraform)
```

### 1. `cti-sync` container (new, `cti-sync/`)

Python 3.12, built locally like the Fluentd image
(`local/cti-sync:<version>`). Commands:

- `cti-sync run` — the long-running loop (default container command).
- `cti-sync seed --mocker-org <path>` — one-shot: creates indicators in the
  configured platform for every `network.attacker_ips` entry in a Mocker
  `org.yaml`, labelled `lab-seed` and `mocker`, TLP:CLEAR, so the lab loop
  works without real feeds. Idempotent (looks up before creating).

**Adapters** (`cti_sync/adapters/opencti.py`, `.../yeti.py`) implement:

```python
class Adapter(Protocol):
    def fetch(self, since: datetime | None) -> Iterator[Indicator]: ...
    def fetch_all(self) -> Iterator[Indicator]: ...
    def create_indicator(self, value: str, type: str, labels: list[str]) -> None: ...  # for seed
```

- **OpenCTI**: GraphQL `indicators` query, paginated, filtered on
  `updated_at > since`. Only STIX patterns that are a single comparison
  (`[ipv4-addr:value = '…']`, `ipv6-addr`, `domain-name`, `url`,
  `file:hashes.'SHA-256'|MD5|SHA-1`) are converted; compound patterns are
  skipped and counted in the log. Revoked indicators → delete.
  `x_opencti_score` → `threat.indicator.confidence` bucket.
- **YETI** (v2 API): exports observables of types ipv4/ipv6/hostname/url/
  sha256/md5/sha1 that carry at least one tag (tag filter configurable,
  default: any tag). Tag expiry → `valid_until`. Exact endpoints and auth flow
  to be confirmed against the YETI version pinned (see "Left to the builder").

**Indicator document** in `ti-indicators`, `_id` =
`<platform>:<platform indicator id>:<atomic value>`:

```json
{
  "@timestamp": "...",                       // sync time
  "event": { "kind": "enrichment", "category": ["threat"], "type": ["indicator"] },
  "threat": {
    "feed": { "name": "opencti" },
    "indicator": {
      "type": "ipv4-addr",                   // ECS indicator types
      "ip": "198.51.100.23",                 // or url.full / url.domain / file.hash.sha256 ...
      "first_seen": "...", "modified_at": "...",
      "confidence": "High",
      "description": "...",
      "provider": "<author / source org>",
      "marking": { "tlp": "CLEAR" },
      "reference": "<link back to the platform UI>"
    }
  },
  "labels": ["lab-seed", "mocker"],
  "cti": { "platform": "opencti", "source_id": "...", "valid_until": "...", "sync_run": "<uuid>" }
}
```

**Sync loop**:

- Every `CTI_SYNC_INTERVAL` (default 15 min): incremental fetch since the last
  cursor (cursor kept in a small named volume), bulk upsert.
- Every `CTI_FULL_RESYNC` (default 24 h): full fetch tagged with a new
  `cti.sync_run`, then `delete_by_query` for this platform's docs with a
  different `sync_run` — this is how deletions on the platform propagate.
- Each run: `delete_by_query` where `cti.valid_until < now`.
- If anything changed: `POST _enrich/policy/<name>/_execute` for each
  `ti-*` policy that exists (404 → log and skip; Terraform may not have run).
- Platform unreachable → log, back off, keep the existing index untouched.

**Config** (env, from `.env`): `CTI_PLATFORM`, `CTI_URL`, `ES_HOST`,
`ES_USER=cti_sync`, `ES_PASSWORD`, `ES_CA`, intervals. The platform API
token is a file mounted from `secrets/cti_token` (`0600`), not an env var.

### 2. `deploy.sh` changes

New flags, persisted in `.env` like the others:

| Flag | Effect |
|---|---|
| `--cti none` (default) | Current behaviour; no CTI services start |
| `--cti opencti` | Start bundled OpenCTI (compose profile `opencti`) + `cti-sync` |
| `--cti yeti` | Start bundled YETI (compose profile `yeti`) + `cti-sync` |
| `--cti external --cti-type opencti\|yeti --cti-url URL --cti-token-file F` | Only `cti-sync`, pointed at an existing platform |

New subcommand: `./deploy.sh cti-seed --mocker-org PATH` → runs
`cti-sync seed` in a one-shot container with the org file mounted read-only.

Provisioning additions (in `provision()`):

- Role `cti_sync`: cluster `["monitor", "manage_enrich"]`; indices `ti-*`
  with `auto_configure, create_index, create_doc, index, write, delete,
  view_index_metadata, read`. User `cti_sync`, password generated into `.env`.
- Role `dac_terraform`: add `ti-*` to its index names (Terraform creates the
  index/template; indicator-match rules created by the `terraform` user read
  it).
- Bundled OpenCTI: generate admin password, admin token (UUIDv4) and
  MinIO/RabbitMQ credentials into `.env`; write the admin token to
  `secrets/cti_token`.
- Bundled YETI: after its API is healthy, create an API key via its CLI
  inside the container and write it to `secrets/cti_token`.
- Kibana advanced setting `securitySolution:defaultThreatIndex` gets
  `ti-indicators` appended (via Kibana API, as `elastic`), so the
  Intelligence page and rule UI find it by default.
- `out/credentials.txt` gains the CTI platform URL and admin login.
- `do_up` order: es01 → provision → kibana, fluentd → CTI platform (if any,
  wait healthy) → `cti-sync`.
- `clean` also removes the CTI volumes and `secrets/cti_token`.

### 3. Bundled platforms (compose profiles)

Both UIs bind to `127.0.0.1` only (OpenCTI `:8080`, YETI `:8081`). Traffic
between `cti-sync` and the platform is plain HTTP on the compose network — a
deliberate exception to the lab's TLS-everywhere posture, flagged in the
README.

- **`opencti` profile**: `opencti-search` (OpenSearch single node, own
  volume, small heap), `opencti-redis`, `opencti-rabbitmq`, `opencti-minio`,
  `opencti` (platform), `opencti-worker`, and feed connectors:
  MITRE ATT&CK, abuse.ch ThreatFox and URLhaus. Versions pinned in `.env`.
  Budget ≈ 8 GB RAM; `preflight` warns if the host has less free.
- **`yeti` profile**: `yeti-arangodb`, `yeti-redis`, `yeti-api`,
  `yeti-frontend`, `yeti-tasks`. `preflight` checks for AVX
  (`grep -q avx /proc/cpuinfo`) and pins ArangoDB 3.8 if absent.

### 4. Terraform example (`examples/terraform/cti/`, committed)

Consumes the existing `out/terraform/provider.tf` and `secrets.auto.tfvars`.
Contains:

- `ti-indicators` index template (ECS `threat.indicator.*` mapping, `ip` type
  for `threat.indicator.ip`, `keyword` for hashes/domains/URLs) and the index.
- Enrich policies (`match` type) on `ti-indicators`:
  `ti-ip` → `threat.indicator.ip`, `ti-domain` → `threat.indicator.url.domain`,
  `ti-url` → `threat.indicator.url.full`, `ti-hash-sha256|md5|sha1` →
  `threat.indicator.file.hash.*`. `execute = true`.
- Normalization pipelines, one per Mocker source (copy, never rename):
  - `cti-normalize-network-flow`: `id.orig_h` → `source.ip`, `id.resp_h` →
    `destination.ip`, `id.orig_p`/`id.resp_p` → `source.port`/`destination.port`.
  - `cti-normalize-cloudtrail`: `sourceIPAddress` → `source.ip`, only when it
    parses as an IP (CloudTrail puts service names like
    `s3.amazonaws.com` there).
  - `cti-normalize-k8s-audit`: `sourceIPs[0]` → `source.ip`.
- `cti-enrich` pipeline:
  1. `pipeline` processors dispatching on `ctx._index` prefix
     (`fluentd-mocker-network-flow-` etc.) to the normalizers.
  2. `enrich` processors for `source.ip`, `destination.ip` (`ti-ip`),
     `url.domain`/`dns.question.name` (`ti-domain`), `url.full` (`ti-url`),
     `file.hash.*` (`ti-hash-*`), each `ignore_missing: true`, writing to a
     temp field.
  3. A script that turns each hit into an entry in `threat.enrichments[]`
     (ECS: `indicator.*`, `matched.atomic`, `matched.field`,
     `matched.type: "indicator_match_rule"`) and adds `cti-match` to `tags`.
  4. Pipeline-level `on_failure`: record `error.message` under
     `cti.enrich_error` and **continue** — never reject the document.
- `fluentd-*` index template with `index.default_pipeline = "cti-enrich"`
  (and `priority` above the built-in templates). It also maps `source.ip`
  and `destination.ip` as `ip` and `threat.enrichments` as `nested`, so
  indicator-match comparisons and Discover filters work on real types instead
  of dynamically-guessed `text`/`keyword`. Existing daily indices keep their
  old mapping; the template applies from the next rollover.
- One `threat_match` detection rule: index `fluentd-*`, threat index
  `ti-indicators`, mappings `source.ip ↔ threat.indicator.ip` OR
  `destination.ip ↔ threat.indicator.ip`, every 5 min, 1 h lookback.

### 5. Testing and verification

- `cti-sync` unit tests (pytest): STIX pattern parsing, both adapters against
  recorded API fixtures, document mapping, delete/expiry logic.
- Pipeline tests: `_ingest/pipeline/cti-enrich/_simulate` with one sample
  event per Mocker source, a hit and a miss, and a forced failure proving
  the document still passes through.
- End-to-end smoke (documented in README): `deploy.sh up --cti opencti` →
  `terraform apply` the example → `deploy.sh cti-seed --mocker-org …` →
  `mocker inject iam-key-k8s-pivot-exfil` → Discover shows
  `tags: cti-match` on events from `198.51.100.x`, and the indicator-match
  rule raises an alert. Same run with `--cti yeti`.
- Regression: `deploy.sh up` with no CTI flag produces the same containers as
  today.

## Decisions made in conversation

- Use cases: hunt in Discover **and** Terraform detections → both ingest-time
  enrichment and indicator-match rules, from one indicator index.
- Approach B (own puller), bundled-but-optional platforms, YETI offered as
  the lightweight alternative.
- Write the mapping step for Mocker's sources.

## Calls I made (correct any)

- Separate OpenSearch for OpenCTI instead of reusing `es01`.
- Enrichment hooks in via the `fluentd-*` template's default pipeline,
  owned by Terraform; Fluentd untouched. Without `terraform apply`, nothing
  is enriched (documented).
- `cti-sync` in Python; 15 min incremental / 24 h full resync.
- Seed command for Mocker's attacker IPs, run manually, not on every `up`.
- Feeds bundled with OpenCTI: MITRE ATT&CK, ThreatFox, URLhaus.
- Plain HTTP between `cti-sync` and the bundled platform, UIs on localhost
  only.
- Normalization copies fields; native Mocker fields stay intact.

## Left to the builder

- Exact image versions to pin for OpenCTI, its connectors, YETI and ArangoDB.
- Whether abuse.ch connectors now need an Auth-Key; if so, make them opt-in
  via `--cti-feed-key` and keep MITRE as the only default feed.
- YETI v2 API specifics: auth flow (API key → token), the observable search
  endpoint, and how to mint an API key headlessly at first boot.
- How `elasticstack` provider resources express the enrich policy and the
  Kibana advanced setting; fall back to `deploy.sh` API calls where a resource
  is missing.
- Internal module layout of `cti-sync`.
