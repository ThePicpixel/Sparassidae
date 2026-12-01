# CTI Enrichment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Feed indicators from OpenCTI or YETI (bundled-optional or external) into an ECS `ti-indicators` index, enrich `fluentd-*` events at ingest, and run Terraform-managed indicator-match rules on the same index.

**Architecture:** A small Python `cti-sync` container pulls indicators through one adapter per platform and writes them to `ti-indicators`, then re-executes the enrich policies. `deploy.sh` provisions accounts, secrets, and optional bundled platforms through compose profiles. A committed Terraform example owns the index template, enrich policies, normalization and enrichment pipelines, the `fluentd-*` template (with `default_pipeline`), and one `threat_match` rule.

**Tech Stack:** Python 3.12, httpx, PyYAML, pytest; Bash (`deploy.sh`); docker/podman compose; Terraform `elastic/elasticstack ~> 0.11`; Elasticsearch/Kibana 9.5.

**Spec:** `docs/superpowers/specs/2026-12-01-cti-enrichment-design.md`

## Global Constraints

- `./deploy.sh up` with no `--cti` flag must produce exactly today's containers and behaviour.
- Enrichment must never block or drop ingestion: every pipeline has an `on_failure` that records `cti.enrich_error` and lets the document through.
- No CTI platform shares `es01`; bundled OpenCTI gets its own OpenSearch.
- Terraform owns templates, ILM, pipelines, enrich policies, and rules. `deploy.sh` owns accounts, certs, secrets, and wiring.
- Indicator index name `ti-indicators`. Enrich policy names: `ti-ip`, `ti-domain`, `ti-url`, `ti-hash-sha256`, `ti-hash-md5`, `ti-hash-sha1`. Pipelines: `cti-enrich`, `cti-normalize-network-flow`, `cti-normalize-cloudtrail`, `cti-normalize-k8s-audit`. Event tag added on a hit: `cti-match`.
- Indicator `_id` = `<platform>:<source_id>:<value>`.
- Sync defaults: `CTI_SYNC_INTERVAL=900` s incremental, `CTI_FULL_RESYNC=86400` s full.
- Platform API token lives in `secrets/cti_token` (`0600`), mounted into `cti-sync` as a file, never an env var.
- Bundled UIs bind to `127.0.0.1` only: OpenCTI `8080`, YETI `8081`.
- Seed labels: `lab-seed`, `mocker`; TLP `CLEAR`.
- Normalizers **copy** native fields; they never rename or remove them.
- Refinement over the spec: `cti-sync` never creates `ti-indicators`. If the index is missing, it logs `ti-indicators missing; apply examples/terraform/cti` and skips the write. This keeps a dynamic mapping from taking over before Terraform runs. The `cti_sync` role therefore gets no `auto_configure`/`create_index`.

## Review Focus

1. **Malformed event fields:** a non-IP value in `id.orig_h`, or a hostname in CloudTrail `sourceIPAddress`, must not set `source.ip` and must not reject the doc. Pinned in Task 9 `simulate` cases `nonip-flow` and `cloudtrail-hostname`.
2. **CTI platform down or returning 5xx:** `run_once` raises nothing to the loop; the index stays untouched and the cursor does not advance. Pinned in Task 6 `test_platform_down_keeps_cursor`.
3. **Unsupported indicator patterns** (compound STIX, YARA, Sigma): skipped and counted, never fatal. Pinned in Task 2 `test_compound_pattern_is_none` and Task 3 `test_fetch_skips_non_stix`.
4. **Re-running `up`:** a second `./deploy.sh up` (with or without `--cti`) keeps the CTI mode from `.env`, the `cti_sync` password, and `secrets/cti_token`. Pinned in Task 7 Step 6.
5. **Case mismatch:** indicator `EVIL.Example.COM` or an uppercase hash must match lowercase event values. The model lowercases domains and hashes. Pinned in Task 1 `test_domain_and_hash_lowercased`.

---

## File Structure

```
cti-sync/
  pyproject.toml            # package cti_sync, deps httpx, pyyaml; dev pytest
  Dockerfile                # python:3.12-slim, non-root, ENTRYPOINT ["cti-sync"], CMD ["run"]
  cti_sync/
    __init__.py
    model.py                # Indicator dataclass, doc_id(), to_doc(), score_to_confidence()
    stix.py                 # parse_pattern()
    adapters/
      __init__.py           # Adapter Protocol, make_adapter()
      opencti.py            # OpenCTIAdapter
      yeti.py               # YetiAdapter
    store.py                # IndicatorStore (Elasticsearch over httpx)
    sync.py                 # SyncState, SyncStats, run_once(), run_forever()
    seed.py                 # load_mocker_attacker_ips(), seed()
    config.py               # Config.from_env()
    cli.py                  # main(): `run` | `seed --mocker-org PATH`
  tests/
    test_model.py test_stix.py test_opencti.py test_yeti.py
    test_store.py test_sync.py test_seed.py
    fixtures/opencti_indicators_page1.json opencti_indicators_page2.json yeti_search.json
docker-compose.yml          # + cti-sync (profile cti), opencti-* (profile opencti), yeti-* (profile yeti)
deploy.sh                   # flags, config, provisioning, profiles, cti-seed, clean
examples/terraform/cti/
  README.md                 # copy provider.tf + tfvars here, apply
  indicators.tf             # ti-indicators template + index
  enrich.tf                 # six enrich policies
  pipelines.tf              # normalizers + cti-enrich
  fluentd_template.tf       # fluentd-* template with default_pipeline
  rules.tf                  # threat_match rule
  pipelines/*.json          # pipeline bodies, loaded with file()
  test/simulate.sh          # runs _simulate for each case, asserts with jq
  test/cases/*.json         # one input doc per case
README.md                   # CTI section
```

All `cti-sync` tests mock HTTP with `httpx.MockTransport`, so no extra test dependencies are needed.

---

### Task 1: `cti-sync` package scaffold and indicator model

**Files:**
- Create: `cti-sync/pyproject.toml`, `cti-sync/cti_sync/__init__.py`, `cti-sync/cti_sync/model.py`
- Test: `cti-sync/tests/test_model.py`

**Interfaces:**
- Produces:
  ```python
  IndicatorType = Literal["ipv4-addr", "ipv6-addr", "domain-name", "url", "file"]
  @dataclass(frozen=True)
  class Indicator:
      platform: str                 # "opencti" | "yeti"
      source_id: str
      type: IndicatorType
      value: str
      modified_at: datetime         # tz-aware UTC
      hash_algo: str | None = None  # "sha256" | "md5" | "sha1" when type == "file"
      first_seen: datetime | None = None
      valid_until: datetime | None = None
      confidence: str = "Not Specified"
      description: str | None = None
      provider: str | None = None
      tlp: str | None = None
      reference: str | None = None
      labels: tuple[str, ...] = ()
      revoked: bool = False
  def score_to_confidence(score: int | None) -> str
  def doc_id(ind: Indicator) -> str
  def to_doc(ind: Indicator, sync_run: str, now: datetime) -> dict
  ```

- [ ] **Step 1: Write `pyproject.toml`.** Use the `cti_sync` package, `requires-python >=3.12`, deps `httpx>=0.27,<1` and `pyyaml>=6`, dev extra `pytest>=8`, and console script `cti-sync = "cti_sync.cli:main"`.

- [ ] **Step 2: Write failing tests**

```python
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

def test_doc_id_format():
    ind = Indicator("opencti", "ind--1", "ipv4-addr", "198.51.100.23", NOW)
    assert doc_id(ind) == "opencti:ind--1:198.51.100.23"

def test_ip_doc_shape():
    ind = Indicator("opencti", "ind--1", "ipv4-addr", "198.51.100.23", NOW,
                    confidence="High", tlp="CLEAR", labels=("lab-seed", "mocker"),
                    valid_until=NOW + timedelta(days=30))
    d = to_doc(ind, "run-1", NOW)
    assert d["threat"]["indicator"]["ip"] == "198.51.100.23"
    assert d["threat"]["indicator"]["type"] == "ipv4-addr"
    assert d["threat"]["feed"]["name"] == "opencti"
    assert d["threat"]["indicator"]["marking"]["tlp"] == "CLEAR"
    assert d["event"] == {"kind": "enrichment", "category": ["threat"], "type": ["indicator"]}
    assert d["labels"] == ["lab-seed", "mocker"]
    assert d["cti"] == {"platform": "opencti", "source_id": "ind--1",
                        "valid_until": "2026-12-31T12:00:00+00:00", "sync_run": "run-1"}
    assert d["@timestamp"] == "2026-12-01T12:00:00+00:00"

def test_value_lands_in_type_specific_field():
    assert to_doc(Indicator("y","1","domain-name","evil.example",NOW),"r",NOW)["threat"]["indicator"]["url"]["domain"] == "evil.example"
    assert to_doc(Indicator("y","1","url","http://evil.example/x",NOW),"r",NOW)["threat"]["indicator"]["url"]["full"] == "http://evil.example/x"
    assert to_doc(Indicator("y","1","file","ab"*32,NOW,hash_algo="sha256"),"r",NOW)["threat"]["indicator"]["file"]["hash"]["sha256"] == "ab"*32

def test_domain_and_hash_lowercased():
    assert to_doc(Indicator("y","1","domain-name","EVIL.Example.COM",NOW),"r",NOW)["threat"]["indicator"]["url"]["domain"] == "evil.example.com"
    assert to_doc(Indicator("y","1","file","AB"*16,NOW,hash_algo="md5"),"r",NOW)["threat"]["indicator"]["file"]["hash"]["md5"] == "ab"*16

def test_none_fields_omitted():
    d = to_doc(Indicator("y","1","ipv4-addr","1.2.3.4",NOW), "r", NOW)
    assert "description" not in d["threat"]["indicator"]
    assert "valid_until" not in d["cti"]

@pytest.mark.parametrize("score,expected", [(None,"Not Specified"),(0,"None"),(29,"Low"),(30,"Medium"),(69,"Medium"),(70,"High"),(100,"High")])
def test_score_to_confidence(score, expected):
    assert score_to_confidence(score) == expected
```

- [ ] **Step 3: Run** `cd cti-sync && pip install -e '.[dev]' && pytest tests/test_model.py -v`. Expected: FAIL (import error).
- [ ] **Step 4: Implement `model.py`.** The IPs go to `threat.indicator.ip` for both v4 and v6. Lowercase `domain-name` and `file` values in `to_doc`, not in the dataclass. `doc_id` uses the value exactly as stored. Dates are written with `isoformat()`.
- [ ] **Step 5: Run.** Expected: PASS.
- [ ] **Step 6: Commit** `git add cti-sync && git commit -m "feat(cti-sync): indicator model and ECS mapping"`

---

### Task 2: STIX pattern parser

**Files:**
- Create: `cti-sync/cti_sync/stix.py`
- Test: `cti-sync/tests/test_stix.py`

**Interfaces:**
- Produces: `def parse_pattern(pattern: str) -> tuple[IndicatorType, str, str | None] | None` returns `(type, value, hash_algo)`, or `None` if the pattern is unsupported.

- [ ] **Step 1: Write failing tests**

```python
@pytest.mark.parametrize("pattern,expected", [
    ("[ipv4-addr:value = '198.51.100.23']", ("ipv4-addr", "198.51.100.23", None)),
    ("[ipv6-addr:value = '2001:db8::1']",   ("ipv6-addr", "2001:db8::1", None)),
    ("[domain-name:value = 'evil.example']", ("domain-name", "evil.example", None)),
    ("[url:value = 'http://evil.example/a?b=\\'c\\'']", ("url", "http://evil.example/a?b='c'", None)),
    ("[file:hashes.'SHA-256' = '" + "a"*64 + "']", ("file", "a"*64, "sha256")),
    ("[file:hashes.MD5 = '" + "b"*32 + "']",        ("file", "b"*32, "md5")),
    ("[file:hashes.'SHA-1' = '" + "c"*40 + "']",    ("file", "c"*40, "sha1")),
    ("  [ipv4-addr:value='1.2.3.4']  ",              ("ipv4-addr", "1.2.3.4", None)),
])
def test_supported(pattern, expected):
    assert parse_pattern(pattern) == expected

@pytest.mark.parametrize("pattern", [
    "[ipv4-addr:value = '1.2.3.4'] OR [ipv4-addr:value = '5.6.7.8']",
    "[ipv4-addr:value = '1.2.3.4' AND network-traffic:dst_port = 443]",
    "[ipv4-addr:value ISSUBSET '10.0.0.0/8']",
    "[email-addr:value = 'a@b.c']",
    "rule x { condition: true }",
    "",
])
def test_compound_pattern_is_none(pattern):
    assert parse_pattern(pattern) is None
```

- [ ] **Step 2: Run** `pytest tests/test_stix.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement `parse_pattern`.** Use one anchored regex for `^\[\s*(object):(path)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$` after `strip()`, then unescape `\'` and `\\`. Map the hash keys `SHA-256`/`SHA256`→`sha256`, `MD5`→`md5`, `SHA-1`/`SHA1`→`sha1`. A CIDR value (contains `/`) under ipv4/ipv6 returns `None`, because CIDR is a spec non-goal.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -am "feat(cti-sync): STIX single-comparison pattern parser"` (with `git add` for new files).

---

### Task 3: OpenCTI adapter

**Files:**
- Create: `cti-sync/cti_sync/adapters/__init__.py`, `cti-sync/cti_sync/adapters/opencti.py`
- Test: `cti-sync/tests/test_opencti.py`, `cti-sync/tests/fixtures/opencti_indicators_page{1,2}.json`

**Interfaces:**
- Consumes: `Indicator`, `score_to_confidence` (Task 1), `parse_pattern` (Task 2).
- Produces:
  ```python
  class Adapter(Protocol):
      platform: str
      skipped: int                                   # unsupported indicators seen in the last fetch
      def fetch(self, since: datetime | None) -> Iterator[Indicator]: ...   # since=None => everything
      def create_indicator(self, value: str, type: IndicatorType, labels: Sequence[str]) -> bool: ...  # False if it already existed
  def make_adapter(platform: str, url: str, token: str, transport: httpx.BaseTransport | None = None,
                   yeti_tags: Sequence[str] = ()) -> Adapter
  class OpenCTIAdapter:  # platform = "opencti"
      def __init__(self, url: str, token: str, transport: httpx.BaseTransport | None = None, page_size: int = 500)
  ```

- [ ] **Step 1: Pin the GraphQL contract.** Clone `OpenCTI-Platform/opencti` at the tag pinned in Task 8 (decide it now and record it in this plan's Task 8). Confirm these against `opencti-graphql/config/schema/opencti.graphql`: the `indicators(first, after, orderBy, orderMode, filters)` arguments, the `FilterGroup` shape, `pageInfo{hasNextPage endCursor}`, the node fields `id standard_id pattern_type pattern valid_from valid_until revoked x_opencti_score description updated_at createdBy{name} objectMarking{definition} objectLabel{value}`, and the `indicatorAdd`/`labelAdd` input fields. Record the exact query and mutation strings as module constants in `opencti.py`. Build the two fixtures from that query shape: page 1 has an IPv4 indicator, a revoked domain indicator, and a `pattern_type: "yara"` indicator, with `hasNextPage: true`. Page 2 has one SHA-256 indicator and `hasNextPage: false`.

- [ ] **Step 2: Write failing tests**

```python
def test_fetch_paginates_and_maps():   # MockTransport serves page1 then page2
    a = OpenCTIAdapter("http://opencti:8080", "tok", transport=t)
    inds = list(a.fetch(None))
    assert [i.type for i in inds] == ["ipv4-addr", "domain-name", "file"]
    ip = inds[0]
    assert ip.platform == "opencti" and ip.value == "198.51.100.23"
    assert ip.confidence == "High"            # fixture score 80
    assert ip.tlp == "CLEAR"                  # objectMarking definition "TLP:CLEAR"
    assert ip.reference == "http://opencti:8080/dashboard/observations/indicators/" + ip.source_id
    assert inds[1].revoked is True

def test_fetch_skips_non_stix():
    a = OpenCTIAdapter(...); list(a.fetch(None))
    assert a.skipped == 1

def test_fetch_sends_bearer_and_since_filter():
    # inspect captured request: Authorization == "Bearer tok"; variables.filters contains
    # {"key": ["updated_at"], "values": ["2026-12-01T00:00:00+00:00"], "operator": "gt"}
    # and orderBy == "updated_at", orderMode == "asc"

def test_create_indicator_idempotent():
    # 1st call: lookup query returns empty -> labelAdd x2 + indicatorAdd sent, returns True
    #   indicatorAdd input.pattern == "[ipv4-addr:value = '198.51.100.23']"
    #   input.pattern_type == "stix", input.x_opencti_main_observable_type == "IPv4-Addr"
    #   input.objectMarking contains the TLP:CLEAR marking id from the lookup
    # 2nd call: lookup returns one node -> no mutation sent, returns False

def test_http_error_raises_httpx_error():
    # transport returns 502 -> fetch raises httpx.HTTPStatusError
    # GraphQL body {"errors":[...]} with 200 -> raises RuntimeError naming the first error message
```

- [ ] **Step 3: Run** `pytest tests/test_opencti.py -v`. Expected: FAIL.
- [ ] **Step 4: Implement `OpenCTIAdapter` and `make_adapter`.** POST to `{url}/graphql`, timeout 30 s. `make_adapter` raises `ValueError` for an unknown platform.
- [ ] **Step 5: Run.** Expected: PASS.
- [ ] **Step 6: Commit** `feat(cti-sync): OpenCTI adapter`.

---

### Task 4: YETI adapter

**Files:**
- Create: `cti-sync/cti_sync/adapters/yeti.py`; modify `adapters/__init__.py` (`make_adapter` handles `"yeti"`)
- Test: `cti-sync/tests/test_yeti.py`, `cti-sync/tests/fixtures/yeti_search.json`

**Interfaces:**
- Consumes: `Adapter` protocol (Task 3), `Indicator` (Task 1).
- Produces: `class YetiAdapter: def __init__(self, url: str, token: str, transport=None, tag_filter: Sequence[str] = (), page_size: int = 500)`, with `platform = "yeti"`.

- [ ] **Step 1: Pin the API contract.** Clone `yeti-platform/yeti` at the tag pinned in Task 10. From `core/web/apiv2/` record these as module constants with a comment naming the tag: the API-key → access-token exchange endpoint, the observable search endpoint with its paging and filter body, the observable add endpoint, and the tag fields. They should include the per-tag `expires`/`last_seen` fields. Map the YETI observable types `ipv4`, `ipv6`, `hostname`, `url`, `sha256`, `md5`, `sha1` to the `IndicatorType` values and `hash_algo`. Build the fixture from the real response shape. It holds one tagged ipv4, one untagged ipv4, one tagged hostname, and one tagged `email` observable (unsupported).

- [ ] **Step 2: Write failing tests**

```python
def test_exchanges_api_key_then_uses_bearer():   # first request hits the token endpoint with the API key
def test_fetch_only_tagged_supported_observables():
    inds = list(YetiAdapter(..., transport=t).fetch(None))
    assert [(i.type, i.value) for i in inds] == [("ipv4-addr", "198.51.100.47"), ("domain-name", "evil.example")]
    assert inds[0].labels == ("mocker",)               # tag names
    assert inds[0].valid_until == <earliest tag expiry in fixture>
def test_tag_filter_restricts():                       # tag_filter=("lab-seed",) -> only observables carrying it
def test_since_filters_on_modified():                  # since passed -> request body carries the time filter recorded in Step 1
def test_create_indicator_idempotent():                # existing observable+tags -> False; else add + tag -> True
def test_unsupported_counted():                        # skipped == 1 (the email observable)
```

- [ ] **Step 3: Run** `pytest tests/test_yeti.py -v`. Expected: FAIL.
- [ ] **Step 4: Implement.** `source_id` is the YETI observable id. `modified_at` is the observable's last-modified time; if it is absent, use the latest tag `last_seen`. `valid_until` is the earliest tag `expires`. `confidence` is `"Not Specified"`. `reference` is `{url}/observables/{id}`.
- [ ] **Step 5: Run.** Expected: PASS.
- [ ] **Step 6: Commit** `feat(cti-sync): YETI adapter`.

---

### Task 5: Elasticsearch indicator store

**Files:**
- Create: `cti-sync/cti_sync/store.py`
- Test: `cti-sync/tests/test_store.py`

**Interfaces:**
- Produces:
  ```python
  POLICIES = ("ti-ip", "ti-domain", "ti-url", "ti-hash-sha256", "ti-hash-md5", "ti-hash-sha1")
  class IndexMissing(Exception): ...
  class IndicatorStore:
      def __init__(self, client: httpx.Client, index: str = "ti-indicators")
      def ensure_index(self) -> None                       # HEAD /<index>; 404 -> raise IndexMissing
      def upsert(self, docs: Iterable[tuple[str, dict]]) -> int        # returns indexed count
      def delete_ids(self, ids: Iterable[str]) -> int
      def delete_stale(self, platform: str, sync_run: str) -> int
      def delete_expired(self, now: datetime) -> int
      def execute_policies(self) -> list[str]              # names executed; 404 per policy -> skipped
  def es_client(url: str, user: str, password: str, ca: str, transport=None) -> httpx.Client
  ```

- [ ] **Step 1: Write failing tests**

```python
def test_ensure_index_missing_raises():          # HEAD -> 404 -> IndexMissing
def test_upsert_sends_ndjson_bulk_in_chunks():   # 1200 docs -> 3 POST /_bulk (chunks of 500), each line pair {"index":{"_index":"ti-indicators","_id":...}}
                                                 # Content-Type application/x-ndjson, body ends with "\n"; returns 1200
def test_upsert_item_errors_counted_not_raised():# bulk response errors:true with 1 failed item -> returns n-1, logs the reason
def test_delete_stale_query():                   # POST /ti-indicators/_delete_by_query?conflicts=proceed
    # body == {"query":{"bool":{"filter":[{"term":{"cti.platform":"opencti"}}],
    #          "must_not":[{"term":{"cti.sync_run":"run-2"}}]}}}; returns response "deleted"
def test_delete_expired_query():                 # range cti.valid_until lt now.isoformat()
def test_execute_policies_skips_missing():       # ti-url -> 404, others 200 -> returns the 5 others in POLICIES order
                                                 # each POST /_enrich/policy/<name>/_execute?wait_for_completion=true
def test_5xx_raises():                           # bulk -> 503 -> httpx.HTTPStatusError
```

- [ ] **Step 2: Run** `pytest tests/test_store.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement.** `es_client` sets basic auth, `verify=ssl.create_default_context(cafile=ca)` when no transport is given, base URL, and a 60 s timeout. `delete_ids` uses `_bulk` delete actions.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(cti-sync): Elasticsearch indicator store`.

---

### Task 6: Sync loop, seed, config, CLI, image

**Files:**
- Create: `cti-sync/cti_sync/{sync,seed,config,cli}.py`, `cti-sync/Dockerfile`
- Test: `cti-sync/tests/test_sync.py`, `cti-sync/tests/test_seed.py`

**Interfaces:**
- Consumes: `Adapter`, `make_adapter` (Tasks 3/4), `IndicatorStore`, `IndexMissing`, `es_client` (Task 5), `to_doc`, `doc_id` (Task 1).
- Produces:
  ```python
  @dataclass
  class SyncState: cursor: datetime | None = None; last_full: datetime | None = None
  @dataclass
  class SyncStats: fetched: int = 0; upserted: int = 0; deleted: int = 0; skipped: int = 0; policies: list[str] = field(default_factory=list)
  def load_state(path: Path) -> SyncState            # missing/corrupt file -> SyncState()
  def save_state(path: Path, state: SyncState) -> None   # atomic: write tmp + os.replace
  def run_once(adapter: Adapter, store: IndicatorStore, state: SyncState, now: datetime,
               full_every: timedelta, run_id: str) -> tuple[SyncState, SyncStats]
  def run_forever(cfg: Config) -> NoReturn
  def load_mocker_attacker_ips(path: Path) -> list[str]   # org.yaml network.attacker_ips
  def seed(adapter: Adapter, ips: Sequence[str]) -> int   # number created
  @dataclass(frozen=True)
  class Config:  # from_env(environ: Mapping[str,str]) -> Config
      platform: str; cti_url: str; token: str; es_url: str; es_user: str; es_password: str; es_ca: str
      interval: int = 900; full_resync: int = 86400; state_path: Path = Path("/state/state.json")
      yeti_tags: tuple[str, ...] = ()
  ```
  The env vars are `CTI_PLATFORM`, `CTI_URL`, `CTI_TOKEN_FILE` (default `/run/secrets/cti_token`; read and stripped), `ES_URL`, `ES_USER`, `ES_PASSWORD`, `ES_CA`, `CTI_SYNC_INTERVAL`, `CTI_FULL_RESYNC`, `CTI_STATE`, `YETI_TAGS` (comma list).

- [ ] **Step 1: Write failing tests** (fake adapter and a fake store recording calls):

```python
def test_first_run_is_full():          # state.last_full None -> adapter.fetch(None); delete_stale(platform, run_id) called; new_state.last_full == now
def test_incremental_uses_cursor():    # last_full = now-1h, cursor = T -> fetch(T); delete_stale not called
def test_full_after_interval():        # last_full = now-25h -> full
def test_cursor_is_max_modified_at():  # new_state.cursor == max(i.modified_at)
def test_revoked_deleted_not_upserted():# revoked indicator -> delete_ids([its doc_id]); not in upsert
def test_expired_purged_each_run():    # delete_expired(now) called on incremental and full runs
def test_policies_executed_only_on_change():  # no upserts/deletes -> execute_policies not called
def test_index_missing_skips_without_advancing():  # ensure_index raises IndexMissing -> stats.upserted 0, returned state == input state
def test_platform_down_keeps_cursor(): # adapter.fetch raises httpx.ConnectError -> run_once re-raises; run_forever test: patched sleep, 2 iterations,
                                       # first raises, second succeeds; state file written only after the success
def test_state_roundtrip_and_corrupt(tmp_path)
# test_seed.py
def test_load_mocker_attacker_ips(tmp_path):   # minimal org.yaml with network.attacker_ips ["198.51.100.23","198.51.100.47"]
def test_seed_creates_with_labels():           # adapter.create_indicator called with (ip, "ipv4-addr", ["lab-seed","mocker"]); returns count of True
def test_seed_rejects_non_ip(tmp_path):        # "not-an-ip" in list -> ValueError naming it
def test_config_reads_token_file(tmp_path)     # token whitespace stripped; missing CTI_PLATFORM -> ValueError
```

- [ ] **Step 2: Run** `pytest -v`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.** `run_forever` builds the adapter and store and loops. Each iteration calls `run_once`. On success it calls `save_state` and logs `stats` as one JSON line. On `httpx.HTTPError`/`RuntimeError` it logs, then backs off with `min(interval, 30 * 2**failures)`. Otherwise it sleeps `interval`. `cli.main`: `run` → `run_forever(Config.from_env(os.environ))`; `seed --mocker-org PATH` → `seed(...)` and prints `seeded N new indicator(s)`. Logging is plain `logging` to stdout.
- [ ] **Step 4: Run** `pytest -v`. Expected: all PASS.
- [ ] **Step 5: Write the Dockerfile.** Use `python:3.12-slim`, `pip install --no-cache-dir .`, user `10001`, `VOLUME /state`, `ENTRYPOINT ["cti-sync"]`, `CMD ["run"]`. Build with `docker build -t local/cti-sync:dev cti-sync/`; expect success. Then `docker run --rm local/cti-sync:dev --help` should print usage.
- [ ] **Step 6: Commit** `feat(cti-sync): sync loop, seed command, container image`.

---

### Task 7: `deploy.sh` CTI wiring (external mode + `cti-sync` service)

**Files:**
- Modify: `deploy.sh` (usage, arg parsing ~`:97-120`, `load_config` ~`:302-340`, `write_env`, `provision` ~`:513-563`, `write_outputs`, `do_up`, `do_clean`, case dispatch ~`:815`)
- Modify: `docker-compose.yml` (add `cti-sync` service, volume `ctisyncstate`)

**Interfaces:**
- Produces for Tasks 8/10:
  - `.env` keys `CTI_MODE` (`none|opencti|yeti|external`, default `none`), `CTI_TYPE` (`opencti|yeti`), `CTI_URL`, `CTI_SYNC_PASSWORD`, `CTI_SYNC_VERSION` (default `dev`).
  - `cti_profiles()` echoes the `--profile` args for the current mode (`cti` plus `opencti` or `yeti` when bundled). The `COMPOSE` array gets them appended after `load_config`.
  - `cti_bundled_up()` is a hook that Tasks 8/10 fill in. In this task it is a no-op for `external`/`none`.
  - `secrets/cti_token` (`0600`). In external mode it is copied from `--cti-token-file`.
- compose `cti-sync`: `profiles: [cti]`, build `./cti-sync`, image `local/cti-sync:${CTI_SYNC_VERSION}`, env `CTI_PLATFORM=${CTI_TYPE}`, `CTI_URL=${CTI_URL}`, `ES_URL=https://es01:9200`, `ES_USER=cti_sync`, `ES_PASSWORD=${CTI_SYNC_PASSWORD}`, `ES_CA=/certs/ca/ca.crt`. Volumes: `./certs:/certs:ro${SELINUX_LABEL}`, `./secrets/cti_token:/run/secrets/cti_token:ro${SELINUX_LABEL}`, `ctisyncstate:/state`. `depends_on: es01 healthy`, `mem_limit: 256m`, `restart: unless-stopped`.

- [ ] **Step 1: Add the flags.** Add `--cti MODE`, `--cti-type TYPE`, `--cti-url URL`, `--cti-token-file FILE` as `OPT_CTI_*`, plus usage lines. Add the `cti-seed` command, which takes `--mocker-org PATH`. Validate early: an unknown `CTI_MODE` → `die`. `external` without a URL, a type, and either a token file or an existing `secrets/cti_token` → `die "external CTI needs --cti-url, --cti-type and --cti-token-file"`. For bundled modes, `CTI_TYPE` is forced to the mode and `CTI_URL` to `http://opencti:8080` or `http://yeti-api:8000` (Task 10 confirms the YETI port).
- [ ] **Step 2: Provision the role and user.** Add role `cti_sync` (cluster `["monitor","manage_enrich"]`; indices `["ti-*"]` privileges `["create_doc","index","write","delete","read","view_index_metadata"]`) and user `cti_sync` in `provision()`, using the existing `check_response` pattern. Add `"ti-*"` to the `dac_terraform` index names. Provision only when `CTI_MODE != none`, except for the `dac_terraform` change, which is unconditional.
- [ ] **Step 3: Wire start-up and teardown.** In `do_up`, after Kibana/Fluentd: if `CTI_MODE != none`, call `cti_bundled_up`, then `"${COMPOSE[@]}" up -d --build cti-sync`. Add a `CTI` block to `out/credentials.txt` (mode, URL). In `do_clean`, `down -v` must include the CTI profiles so their volumes go too. Run it with every profile, `--profile cti --profile opencti --profile yeti`, whatever the mode is. `secrets/` is already removed.
- [ ] **Step 4: Static checks.** Run `bash -n deploy.sh && shellcheck deploy.sh`. Expected: no new warnings compared with `git stash; shellcheck deploy.sh` on the old file.
- [ ] **Step 5: Regression with no CTI.** Run `./deploy.sh clean -y && ./deploy.sh up`. Then `"${COMPOSE}" ps` shows only es01, kibana, fluentd, and `grep CTI_MODE .env` gives `CTI_MODE=none`.
- [ ] **Step 6: External mode and idempotence.** Start a throwaway OpenCTI later (Task 8), or for now point at `http://127.0.0.1:9` with a dummy token. Run `./deploy.sh up --cti external --cti-type opencti --cti-url http://host.containers.internal:9 --cti-token-file /tmp/tok`. Expected: `cti-sync` runs and logs connection errors with backoff without crashing (`compose logs cti-sync`). Record `sha256sum secrets/cti_token` and `grep CTI_SYNC_PASSWORD .env`, then run plain `./deploy.sh up` again. Expected: `CTI_MODE=external` is kept, and the token hash and password are unchanged.
- [ ] **Step 7: Commit** `feat(deploy): CTI flags, cti_sync account, cti-sync service`.

---

### Task 8: Bundled OpenCTI profile

**Files:**
- Modify: `docker-compose.yml` (services `opencti-search`, `opencti-redis`, `opencti-rabbitmq`, `opencti-minio`, `opencti`, `opencti-worker`, `opencti-connector-mitre`, `opencti-connector-threatfox`, `opencti-connector-urlhaus`; volumes `opencti_search`, `opencti_s3`, `opencti_amqp`, `opencti_redis`)
- Modify: `deploy.sh` (`.env` keys, `cti_bundled_up`, preflight RAM check, credentials)

**Interfaces:**
- Consumes: `cti_bundled_up` hook, `CTI_MODE`, `secrets/cti_token` (Task 7).
- Produces: `.env` keys `OPENCTI_VERSION`, `OPENCTI_ADMIN_EMAIL` (default `admin@lab.local`), `OPENCTI_ADMIN_PASSWORD`, `OPENCTI_ADMIN_TOKEN` (UUIDv4), `OPENCTI_HEALTHCHECK_KEY`, `OPENCTI_MINIO_USER/PASSWORD`, `OPENCTI_RABBITMQ_USER/PASSWORD`, `OPENCTI_CONNECTOR_*_ID` (UUIDv4 each), `ABUSECH_AUTH_KEY` (optional).

- [ ] **Step 1: Pin versions.** Take the service definitions from `OpenCTI-Platform/docker` `docker-compose.yml` at the latest stable 6.x tag. Pin that tag as `OPENCTI_VERSION`, and record it in Task 3 Step 1. Adapt the services: every service gets `profiles: [opencti]`. Use OpenSearch instead of Elasticsearch (`opensearchproject/opensearch` pinned, `discovery.type=single-node`, `plugins.security.disabled=true`, `OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g`). The platform gets `ELASTICSEARCH__ENGINE_SELECTOR=opensearch`. The platform port is `127.0.0.1:8080:8080`. No other ports are published.
- [ ] **Step 2: Decide the abuse.ch feeds.** Check the pinned ThreatFox and URLhaus connector READMEs for an `Auth-Key` requirement. If one is required, those two connectors get an extra `profiles: [opencti-abusech]`, and `deploy.sh` adds that profile only when `ABUSECH_AUTH_KEY` is set (new flag `--cti-feed-key KEY`, the spec's name). MITRE is always on.
- [ ] **Step 3: Generate secrets and start the platform.** `load_config` generates the OpenCTI secrets the same way as the existing ones, so they are reused from `.env` on rerun. `cti_bundled_up` for `opencti`: write `OPENCTI_ADMIN_TOKEN` to `secrets/cti_token` with `0600`. Then run `"${COMPOSE[@]}" up -d` on the opencti services and wait for `opencti` with a 600 s timeout. Wait using a healthcheck in compose: `curl -sf http://localhost:8080/health?health_access_key=$OPENCTI_HEALTHCHECK_KEY`. `credentials.txt` gets the OpenCTI URL, email, and password.
- [ ] **Step 4: Preflight RAM check.** When `CTI_MODE=opencti`, warn if `MemAvailable` in `/proc/meminfo` is under 8 GiB. This is a warning only.
- [ ] **Step 5: Verify.** Run `./deploy.sh up --cti opencti`. Expected: all opencti services are healthy, and `curl -s http://127.0.0.1:8080/graphql -H "Authorization: Bearer $(cat secrets/cti_token)" -H 'content-type: application/json' -d '{"query":"{ me { name } }"}'` returns the admin. Within 15 min `cti-sync` logs a stats line. Until Task 9 has been applied, that line is the `ti-indicators missing` warning.
- [ ] **Step 6: Commit** `feat(deploy): optional bundled OpenCTI`.

---

### Task 9: Terraform example — indicator index, enrichment, normalization, rule

**Files:**
- Create: everything under `examples/terraform/cti/` (see File Structure)

**Interfaces:**
- Consumes: `out/terraform/provider.tf` + `secrets.auto.tfvars` (existing), and the index, policy, and pipeline names from Global Constraints.
- Produces: the resources that `cti-sync` (Task 5's `ensure_index` and `execute_policies`) and the README smoke test rely on.

- [ ] **Step 1: Write the simulate cases first** (`test/cases/<name>.json`). Each file is `{"index": "...", "source": {...}, "expect": {<jq path>: <value>}}`:
  - `flow-hit`: index `fluentd-mocker-network-flow-2026.12.01`, `id.orig_h` `10.0.1.5`, `id.resp_h` `198.51.100.23` → `.source.ip=="10.0.1.5"`, `.destination.ip=="198.51.100.23"`, `.tags|index("cti-match")!=null`, `.threat.enrichments[0].matched.field=="destination.ip"`, `.threat.enrichments[0].matched.atomic=="198.51.100.23"`, `.threat.enrichments[0].matched.type=="indicator_match_rule"`, `.threat.enrichments[0].indicator.ip=="198.51.100.23"`, and `."id.resp_h"` still present.
  - `flow-miss`: same with `203.0.113.10` → `.threat==null`, `.tags==null`.
  - `cloudtrail-hit`: index `fluentd-mocker-aws-cloudtrail-…`, `sourceIPAddress` `198.51.100.47` → `.source.ip=="198.51.100.47"`, cti-match.
  - `cloudtrail-hostname`: `sourceIPAddress` `s3.amazonaws.com` → `.source==null`, `.cti.enrich_error==null`.
  - `k8s-hit`: index `fluentd-mocker-k8s-audit-…`, `sourceIPs` `["198.51.100.23","10.0.0.1"]` → `.source.ip=="198.51.100.23"`, cti-match.
  - `nonip-flow`: `id.orig_h` `"garbage"` → doc returned (no `.error`), `.source==null`.
  - `other-index`: index `fluentd-test.event-…` with `{"message":"hello"}` → unchanged apart from no error.
- [ ] **Step 2: Write `test/simulate.sh ES_URL CA USER PASS`.** For each case, POST `/_ingest/pipeline/cti-enrich/_simulate` with `{"docs":[{"_index":…,"_source":…}]}` and evaluate every `expect` entry with `jq -e`. Print `PASS <case>`/`FAIL <case> <path>` and exit non-zero on any failure. Run it now against the running lab. Expected: it fails because the pipeline does not exist yet.
- [ ] **Step 3: Write the Terraform.**
  - `indicators.tf`: `elasticstack_elasticsearch_index_template` `ti-indicators` (pattern `ti-indicators*`, priority 500). Mappings: `threat.indicator.ip: ip`; `threat.indicator.url.domain`, `url.full`, `file.hash.{sha256,md5,sha1}`, `type`, `confidence`, `marking.tlp`, `cti.platform`, `cti.source_id`, `cti.sync_run`: `keyword`; `cti.valid_until`, `@timestamp`, `threat.indicator.{first_seen,modified_at}`: `date`; `dynamic: false`. Plus `elasticstack_elasticsearch_index` `ti-indicators` that depends on it.
  - `enrich.tf`: six `elasticstack_elasticsearch_enrich_policy` (`policy_type = "match"`, `indices = ["ti-indicators"]`). The match fields are those in the spec, and `enrich_fields = ["threat.indicator", "threat.feed", "labels"]`, `execute = true`. Each one `depends_on` the index.
  - `pipelines.tf` + `pipelines/*.json`: `elasticstack_elasticsearch_ingest_pipeline` resources whose `processors`/`on_failure` come from `jsondecode(file(...))`.
    - Normalizers use `convert` with `type: "ip"` from the native field into the ECS field, plus `ignore_missing` and `ignore_failure`. A failed conversion leaves the ECS field unset.
    - `k8s-audit` copies `sourceIPs.0` the same way.
    - Every pipeline resource `depends_on` all six enrich policies, because Elasticsearch rejects a pipeline whose enrich processor names a policy that has never been executed.
    - `cti-enrich`:
      1. Three `pipeline` processors with `if: "ctx._index != null && ctx._index.startsWith('fluentd-mocker-network-flow-')"` and similar conditions.
      2. Enrich processors writing to `_tmp_cti.<field_key>`: `source.ip` and `destination.ip` → `ti-ip`; `url.domain` and `dns.question.name` → `ti-domain`; `url.full` → `ti-url`; `file.hash.sha256|md5|sha1` → `ti-hash-*`. All use `ignore_missing: true`.
      3. One painless `script` that walks `_tmp_cti`. For each hit it appends `{indicator: hit.threat.indicator, feed: hit.threat.feed, matched: {atomic: <event value>, field: <event field>, type: "indicator_match_rule"}}` to `threat.enrichments`, adds `cti-match` to `tags` without duplicates, and removes `_tmp_cti`.
      4. Pipeline `on_failure`: `set cti.enrich_error = {{ _ingest.on_failure_message }}`, then `remove _tmp_cti` with `ignore_missing`.
  - `fluentd_template.tf`: template `fluentd-cti` with pattern `fluentd-*`, priority 300, `index.default_pipeline = "cti-enrich"`, and mappings `source.ip: ip`, `destination.ip: ip`, `threat.enrichments: nested`. It must not set `data_stream`.
  - `rules.tf`: `elasticstack_kibana_security_detection_rule` `cti_ip_match` with `type = "threat_match"`, `index = ["fluentd-*"]`, `threat_index = ["ti-indicators"]`, `threat_query = "@timestamp >= \"now-30d/d\""`, `threat_mapping` = two OR'd entries (`source.ip`↔`threat.indicator.ip`, `destination.ip`↔`threat.indicator.ip`), `interval = "5m"`, `from = "now-65m"`, `severity = "high"`, `risk_score = 73`, `enabled = true`, `query = "*"`, `language = "kuery"`. If the pinned provider lacks a `threat_match` attribute, fall back to `elasticstack_kibana_security_detection_rule` via the provider version that has it, and bump the `~>` constraint in `deploy.sh`'s `provider.tf` heredoc in the same commit.
  - `README.md`: copy `out/terraform/*.tf` and the tfvars here, `terraform init && terraform apply`, then run `test/simulate.sh`.
- [ ] **Step 4: Apply and seed a test indicator.** Run `terraform apply`. Expected: it succeeds. Bulk-index two test indicators as `elastic` (`198.51.100.23`, `198.51.100.47`, `cti.platform:"test"`) into `ti-indicators`, then `POST _enrich/policy/ti-ip/_execute`.
- [ ] **Step 5: Run** `test/simulate.sh …`. Expected: every case prints PASS.
- [ ] **Step 6: Live ingest check.** Run `curl -X POST -d 'json={"id.orig_h":"10.0.1.5","id.resp_h":"198.51.100.23"}' http://localhost:9880/mocker-network-flow`. After 10 s, `GET fluentd-mocker-network-flow-*/_search?q=tags:cti-match` returns the document. Then delete the test indicators.
- [ ] **Step 7: Commit** `feat(terraform): CTI enrichment and indicator-match example`.

---

### Task 10: Bundled YETI profile

**Files:**
- Modify: `docker-compose.yml` (services `yeti-arangodb`, `yeti-redis`, `yeti-api`, `yeti-frontend`, `yeti-tasks`; volumes `yeti_arango`, `yeti_redis`)
- Modify: `deploy.sh` (`.env` keys, `cti_bundled_up` yeti branch, AVX preflight)

**Interfaces:**
- Consumes: Task 7 hooks; YETI API contract recorded in Task 4 Step 1.
- Produces: `.env` keys `YETI_VERSION`, `YETI_ARANGO_VERSION`, `YETI_ADMIN_PASSWORD`, `YETI_AUTH_SECRET`.

- [ ] **Step 1: Pin versions.** Take the service definitions from `yeti-platform/yeti-docker` (prod compose) at the latest stable tag. Pin it as `YETI_VERSION` and record it in Task 4 Step 1. All services get `profiles: [yeti]`. The frontend gets `127.0.0.1:8081:80`. Confirm the API's internal port and set `CTI_URL` accordingly (Task 7 Step 1).
- [ ] **Step 2: AVX preflight.** When `CTI_MODE=yeti`: if `grep -qw avx /proc/cpuinfo` fails, set `YETI_ARANGO_VERSION=3.8.9` and warn. Otherwise use the version from yeti-docker.
- [ ] **Step 3: Start YETI and mint the API key.** `cti_bundled_up` for `yeti`: start the services and wait for the API's health. If `secrets/cti_token` is absent, create the admin user and an API key through YETI's CLI inside `yeti-api` (the command recorded in Task 4 Step 1). Write the key to `secrets/cti_token` with `0600`. If the file exists, leave it.
- [ ] **Step 4: Verify.** Run `./deploy.sh clean -y && ./deploy.sh up --cti yeti`. Expected: YETI is healthy, `cti-sync` logs a stats line with no auth error, and the UI loads at `http://127.0.0.1:8081`. Rerunning `./deploy.sh up` keeps the token (same `sha256sum`).
- [ ] **Step 5: Commit** `feat(deploy): optional bundled YETI`.

---

### Task 11: Kibana threat-index setting, `cti-seed`, README, end-to-end

**Files:**
- Modify: `deploy.sh` (`cti-seed` command implementation, Kibana advanced setting in `do_up`)
- Modify: `README.md` (new "CTI enrichment" section; layout table gains `cti-sync/`, `examples/terraform/cti/`)

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Add `ti-indicators` to Kibana's threat-index setting.** In `do_up`, after Kibana is healthy and when `CTI_MODE != none`, GET `/api/kibana/settings` as `elastic` (via `es01` exec, using `curl` to `https://kibana:5601` with the CA). If `securitySolution:defaultThreatIndex` lacks `ti-indicators`, POST it back with `ti-indicators` appended. Verify with `GET /api/kibana/settings | jq '.settings["securitySolution:defaultThreatIndex"].userValue'`, which should contain `ti-indicators`. Running it twice must not add a duplicate.
- [ ] **Step 2: Implement `./deploy.sh cti-seed --mocker-org PATH`.** Check `require_env` and `CTI_MODE != none` (otherwise `die`), resolve the path with `realpath`, and run `"${COMPOSE[@]}" run --rm -v "$PATH:/seed/org.yaml:ro${SELINUX_LABEL}" cti-sync seed --mocker-org /seed/org.yaml`. Verify against bundled OpenCTI: the first run prints `seeded 2 new indicator(s)` and the second prints `seeded 0`.
- [ ] **Step 3: README.** Document the flags, the `cti-seed` command, the Terraform example, the 8 GB note for OpenCTI and the AVX note for YETI, and the plain-HTTP internal hop. Note that `cti-sync` cannot reach a platform on the host's `localhost` (use `host.containers.internal` or the LAN IP). State that nothing is enriched until `examples/terraform/cti` is applied.
- [ ] **Step 4: End-to-end smoke, OpenCTI.** Run `./deploy.sh clean -y && ./deploy.sh up --cti opencti`, apply `examples/terraform/cti`, run `./deploy.sh cti-seed --mocker-org ../Mocker/org.yaml`, and wait for one sync (or `compose restart cti-sync`). Then run `mocker start --org ../Mocker/org.yaml --fluentd-url http://localhost:9880`, followed by `mocker inject iam-key-k8s-pivot-exfil --speed 5`. Expected:
  - Discover on `fluentd-*` with `tags : "cti-match"` shows the CloudTrail, k8s and flow events from `198.51.100.x`.
  - Benign events have no `threat` field.
  - Within 10 min, Security → Alerts shows `cti_ip_match` alerts.
- [ ] **Step 5: End-to-end smoke, YETI.** Repeat Step 4 with `--cti yeti`. Expected: the same results.
- [ ] **Step 6: Commit** `feat: CTI seed command, Kibana threat index, docs`.
