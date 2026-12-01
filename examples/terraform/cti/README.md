# CTI enrichment and indicator match (Terraform example)

Creates everything Elasticsearch and Kibana need to use the indicators that
`cti-sync` pulls from OpenCTI or YETI. Until this is applied, `cti-sync` logs
`ti-indicators missing; apply examples/terraform/cti` and nothing is enriched.

| File | What it creates |
| --- | --- |
| `indicators.tf` | `ti-indicators` index template (ECS `threat.indicator.*`, `dynamic: false`) and the index |
| `enrich.tf` | Match enrich policies `ti-ip`, `ti-domain`, `ti-url`, `ti-hash-sha256`, `ti-hash-md5`, `ti-hash-sha1` |
| `pipelines.tf`, `pipelines/*.json` | `cti-normalize-network-flow`, `cti-normalize-cloudtrail`, `cti-normalize-k8s-audit`, `cti-enrich` |
| `fluentd_template.tf` | `fluentd-cti` template: `fluentd-*` indices get `index.default_pipeline = cti-enrich` |
| `rules.tf` | `CTI - IP indicator match` threat-match detection rule |
| `test/` | `_simulate` cases for `cti-enrich` |

## What happens to an event

1. `cti-enrich` runs on every new `fluentd-*` document. Events from Mocker's
   network flow, CloudTrail and Kubernetes audit indices first go through a
   normalizer that **copies** the native IP fields into ECS `source.ip` /
   `destination.ip` (and ports for flows). Native fields are never renamed or
   removed. A value that is not an IP (for example CloudTrail's
   `sourceIPAddress: s3.amazonaws.com`) leaves the ECS field unset.
2. `source.ip`, `destination.ip`, `url.domain`, `dns.question.name`,
   `url.full` and `file.hash.*` are looked up in the enrich indices.
3. Each hit becomes an entry in `threat.enrichments[]` (`indicator`, `feed`,
   `matched.{atomic,field,type}`) and the event gets the tag `cti-match`.
4. Enrichment never blocks ingestion. Any failure is recorded in
   `cti.enrich_error` and the document is indexed anyway.

The template only applies to indices created after the apply. Fluentd writes
daily indices, so existing `fluentd-*` indices are enriched from the next day
(or delete today's index if it only holds test data).

## Apply

Run from this directory. Works with `terraform` or `tofu` (OpenTofu).

```sh
cp ../../../out/terraform/provider.tf ../../../out/terraform/secrets.auto.tfvars .
```

The generated `provider.tf` already trusts the lab CA in both provider
blocks (`ca_file` for Elasticsearch, `ca_certs` for Kibana). Labs deployed
before that was added need `ca_certs = [var.ca_file]` inside `kibana { ... }`,
or a fresh copy after `./deploy.sh up`. The copied files hold secrets and are
git-ignored, as are `.terraform/`, the lock file and state.

```sh
terraform init && terraform apply     # or: tofu init && tofu apply
```

The detection rule needs `elastic/elasticstack` 0.11.18 or later (the first
release with `elasticstack_kibana_security_detection_rule`). The `~> 0.11`
constraint in `provider.tf` resolves to the newest 0.x release on a fresh
`init`; tested with 0.17.0.

After the apply, `cti-sync` writes indicators on its next cycle. To trigger
it now: `podman restart cti-sync` (or `docker restart cti-sync`).

## Test the pipeline

`test/simulate.sh` posts each `test/cases/*.json` to
`_ingest/pipeline/cti-enrich/_simulate` and checks the result with `jq`. It
prints `PASS <case>` or `FAIL <case> <jq path>` and exits non-zero on any
failure.

```sh
# the password comes from the environment, never the command line
ES_PASSWORD="$PASS" test/simulate.sh https://localhost:9200 ../../../certs/ca/ca.crt elastic
```

The hit cases need two test indicators, `198.51.100.23` and `198.51.100.47`.
Seed them, refresh the `ti-ip` enrich index, run the tests, then remove them:

```sh
CA=../../../certs/ca/ca.crt; ES=https://localhost:9200
# A curl config file keeps the password out of `ps` (printf is a shell
# builtin, so "$PASS" never reaches a process's argv). 0600 from the start.
RC=./curlrc.local
(umask 077; printf 'user = "elastic:%s"\n' "$PASS" > "$RC")

for ip in 198.51.100.23 198.51.100.47; do
  curl -s -K "$RC" --cacert "$CA" -H 'Content-Type: application/json' \
    -X PUT "$ES/ti-indicators/_doc/test:manual:$ip?refresh=true" -d '{
      "@timestamp": "2026-12-01T00:00:00Z",
      "threat": {"indicator": {"type": "ipv4-addr", "ip": "'"$ip"'",
                 "confidence": "High", "modified_at": "2026-12-01T00:00:00Z"},
                 "feed": {"name": "test"}},
      "cti": {"platform": "test", "source_id": "manual", "sync_run": "manual"}}'
done
curl -s -K "$RC" --cacert "$CA" -X POST "$ES/_enrich/policy/ti-ip/_execute"

ES_PASSWORD="$PASS" test/simulate.sh "$ES" "$CA" elastic

# (run the live Fluentd check below here, while the indicators exist)

# clean up
curl -s -K "$RC" --cacert "$CA" -H 'Content-Type: application/json' \
  -X POST "$ES/ti-indicators/_delete_by_query?refresh=true" \
  -d '{"query": {"term": {"cti.platform": "test"}}}'
curl -s -K "$RC" --cacert "$CA" -X POST "$ES/_enrich/policy/ti-ip/_execute"
rm -f "$RC"
```

Live check through Fluentd (with the test indicators still present):

```sh
curl -X POST -d 'json={"id.orig_h":"10.0.1.5","id.resp_h":"198.51.100.23"}' \
  http://localhost:9880/mocker-network-flow
# ~10 s later
curl -s -K "$RC" --cacert "$CA" "$ES/fluentd-mocker-network-flow-*/_search?q=tags:cti-match"
```

## Notes

- Fluentd delivers Zeek-style keys such as `id.orig_h` with a literal dot in
  the key name. Ingest field paths can't address those, so
  `cti-normalize-network-flow` stages them under a temporary `_cti_norm`
  object with a short script before converting. It also accepts the nested
  `id.orig_h` form.
- `fluentd-cti` types `source.ip`, `destination.ip` and `threat.enrichments`
  with dynamic templates, not fixed properties. A fixed `source` object
  would reject records whose `source` is a string, such as Docker's fluentd
  log driver output (`"source": "stdout"`).
- Elasticsearch refuses to delete an enrich policy while a pipeline still
  references it (observed on 9.5: `409 Could not delete policy [...] because
  a pipeline is referencing it`). If a change forces a policy to be
  replaced, tear down as below, then apply again.

## Teardown

Every `fluentd-*` index created while `fluentd-cti` existed keeps
`index.default_pipeline: cti-enrich` in its own settings, and deleting the
template does not clear it. Elasticsearch 9.5 then refuses to delete the
pipeline (observed: `pipeline [cti-enrich] cannot be deleted because it is
the default pipeline for N index(es)`), so a plain `destroy` stops halfway.
Do it in this order (also before removing `cti-enrich` from the
configuration):

```sh
# 1. Stop new fluentd-* indices from picking up the pipeline.
terraform destroy -target=elasticstack_elasticsearch_index_template.fluentd_cti

# 2. Clear the setting on existing indices. Run it as the `terraform` user
#    (role dac_terraform has `all` on fluentd-*; password in
#    out/credentials.txt) or as `elastic`. RC is a curl config file holding
#    user = "terraform:<password>"; Fluentd keeps writing meanwhile, just
#    without enrichment.
curl -s -K "$RC" --cacert "$CA" -H 'Content-Type: application/json' \
  -X PUT "$ES/fluentd-*/_settings" -d '{"index.default_pipeline": null}'

# 3. Remove the rest.
terraform destroy
```

`terraform destroy` removes `ti-indicators` and the indicators in it
(`deletion_protection = false`). `cti-sync` refills it on its next full
resync after a re-apply.
