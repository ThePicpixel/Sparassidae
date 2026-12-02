# Single-node Elastic stack

Elasticsearch + Kibana + Fluentd in containers, with TLS on every hop, secrets
held in keystores rather than environment variables, and provisioned
credentials for Terraform-managed detection rules.

```bash
chmod +x deploy.sh                       # once, after download
./deploy.sh                              # deploy with generated passwords
./deploy.sh up --password 'hunter2' --version 9.5.0 --heap 4g
./deploy.sh status
./deploy.sh creds
./deploy.sh clean
./deploy.sh up --cti yeti                # optional: bundled threat-intel platform
```

Everything is idempotent. Re-running `up` reuses existing certificates,
keystores and API keys; `--rotate-keys` re-issues the Terraform key.

## Layout

| Path | Committed? | What |
| --- | --- | --- |
| `deploy.sh` | yes | The whole thing |
| `docker-compose.yml` | yes | Three services, plus the CTI ones behind profiles |
| `fluentd/` | yes | Image + config |
| `cti-sync/` | yes | Indicator sync from OpenCTI/YETI into `ti-indicators` |
| `examples/terraform/cti/` | yes | Enrichment pipelines, enrich policies, indicator-match rule |
| `.env` | no | Config and passwords, `0600` |
| `certs/` | no | CA and PEM leaf certs |
| `secrets/` | no | `elasticsearch.keystore`, `kibana.keystore`, `cti_token` |
| `out/` | no | Credentials and generated Terraform files |

## What the script does

1. **Preflight** — Docker Compose v2, daemon reachable, `vm.max_map_count`.
2. **Config** — flag > existing `.env` > default. Unset passwords are generated
   as 24-char secrets, Kibana encryption keys as 48-char.
3. **PKI** — a throwaway `elasticsearch` container runs `elasticsearch-certutil`
   to issue a local CA and PEM certs for `es01` and `kibana`, with `localhost`
   and `127.0.0.1` in the SANs so host-side tools work. Add more with `--san`.
4. **Keystores** — `elasticsearch.keystore` holds `bootstrap.password`;
   `kibana.keystore` holds `elasticsearch.password` plus the three
   `xpack.*.encryptionKey` values. Both are bind-mounted as single files, so no
   secret appears in `docker-compose.yml` or in container environment.
5. **Bring-up** — `es01` first, then wait on its healthcheck.
6. **Provisioning** — sets the `kibana_system` password, creates the
   `fluentd_writer` and `dac_terraform` roles and their users, and issues the
   Terraform API key. Runs via `docker compose exec` inside `es01`, so the
   `elastic` password never hits the host process table.
7. **Outputs** — `out/credentials.txt`, `out/terraform/`, `out/fluentd/`.
8. **Kibana and Fluentd** start last, once their accounts exist.

## Security posture

Transport TLS uses `verification_mode: certificate`; HTTP TLS and Kibana's
connection to Elasticsearch use full hostname verification. Kibana serves
HTTPS to the browser with its own leaf cert. Because the CA is self-signed
you'll get a browser warning on first visit — import `certs/ca/ca.crt` into
your trust store to clear it, or terminate TLS at a proxy with a real cert
and point `SERVER_PUBLICBASEURL` at that.

The `elastic` superuser is only used by `deploy.sh` during provisioning.
Fluentd and Terraform each get a least-privilege role instead.

## Terraform / Detection-as-Code

`out/terraform/` contains a `provider.tf` skeleton and a
`secrets.auto.tfvars` (`0600`) with a working endpoint, CA path, API key and
the `terraform` user's credentials. Copy them next to your rule definitions:

```bash
cp out/terraform/*.tf out/terraform/*.tfvars ~/my-detections/
cd ~/my-detections && terraform init && terraform plan
```

Two things worth knowing. The provider needs **both** blocks: Kibana resources
such as `elasticstack_kibana_security_detection_rule` authenticate with
username and password, while the Elasticsearch block (index templates, ILM,
ingest pipelines) uses the API key. Both blocks trust the lab CA through
`ca_file` (Elasticsearch) and `ca_certs` (Kibana); tested with provider 0.17.0.

Index templates and ILM are deliberately left unmanaged by this script, per the
design: Terraform owns them. Until you define one, Fluentd relies on the
`auto_configure` privilege and dynamic mapping.

## Fluentd

The container listens on `24224` (forward, TCP and UDP) and `9880` (HTTP), and
writes to daily `fluentd-YYYY.MM.DD` indices over TLS as the `fluentd` user.
Buffers are on-disk in a named volume and retry forever, so a restart of
Elasticsearch doesn't drop events.

```bash
# smoke test
curl -X POST -d 'json={"message":"hello"}' http://localhost:9880/test.event

# ship a container's logs
docker run --log-driver=fluentd \
  --log-opt fluentd-address=localhost:24224 \
  --log-opt tag=fluentd.myapp  myimage
```

`out/fluentd/forward-client.conf` is a ready-made config for shipping in from
another host, alongside a copy of the CA.

## CTI enrichment

Optional. With `--cti`, a `cti-sync` container copies indicators from a
threat-intel platform into the `ti-indicators` index, Fluentd events are
enriched against them at ingest, and an indicator-match rule raises alerts.
Without `--cti` the lab is exactly the three services above.

```bash
./deploy.sh up --cti opencti                       # bundled OpenCTI 6.9.29
./deploy.sh up --cti yeti                          # bundled YETI 2.13.1
./deploy.sh up --cti external --cti-type opencti \
  --cti-url https://cti.example.lan --cti-token-file ./token
./deploy.sh cti-seed --mocker-org ../Mocker/org.yaml
```

| Flag | What |
| --- | --- |
| `--cti MODE` | `none` (default), `opencti`, `yeti` or `external` |
| `--cti-type TYPE` | `opencti` or `yeti`; external mode only, bundled modes set it |
| `--cti-url URL` | Platform base URL as seen from the containers; external mode only |
| `--cti-token-file FILE` | API token, copied to `secrets/cti_token` (`0600`); external mode only. Bundled modes write their own |
| `--cti-feed-key KEY` | abuse.ch Auth-Key; turns on the ThreatFox and URLhaus connectors (`opencti` only) |

`up` also adds `ti-indicators` to Kibana's `securitySolution:defaultThreatIndex`
advanced setting, next to whatever is already there (by default `logs-ti_*`).

**Nothing is enriched until you apply the Terraform example.** Terraform owns
the `ti-indicators` index, the enrich policies, the ingest pipelines and the
rule; `cti-sync` logs `ti-indicators missing; apply examples/terraform/cti`
until then. See [`examples/terraform/cti/README.md`](examples/terraform/cti/README.md)
— it works with `terraform` or `tofu`. Labs deployed before CTI support
existed issued a Terraform API key that doesn't cover `ti-*`: re-issue it with
`./deploy.sh up --rotate-keys`, then copy the new `out/terraform/*` files.

Removing the example needs a set order, because existing `fluentd-*` indices
keep `cti-enrich` as their default pipeline: see the example README's
[Teardown](examples/terraform/cti/README.md#teardown) section.

**`cti-seed`** creates Mocker's attacker IPs (`network.attacker_ips` in its
`org.yaml`) as indicators in the platform, labelled `lab-seed` and `mocker`,
TLP:CLEAR. It runs a one-shot `cti-sync` container and is idempotent: the
second run prints `seeded 0 new indicator(s)`. The indicators reach
Elasticsearch on the next sync (every 15 min); `podman restart cti-sync` (or
`docker restart cti-sync`) syncs now.

`cti-sync` reads three optional settings from `.env` or the environment of
`./deploy.sh up` (which keeps them in `.env`):

| Variable | Default | What |
| --- | --- | --- |
| `CTI_SYNC_INTERVAL` | `900` | Seconds between syncs |
| `CTI_FULL_RESYNC` | `86400` | Seconds between full resyncs (which also drop indicators deleted in the platform) |
| `YETI_TAGS` | empty | Comma-separated YETI tags to import; empty imports every observable with a fresh tag |

From YETI, only observables with at least one *fresh* tag are imported (and,
with `YETI_TAGS`, a fresh tag from that list). An indicator expires at the
latest expiry of those tags, or never if one of them never expires.

### End-to-end smoke test

With Mocker checked out next to this repository
(adjust `../Mocker` otherwise):

```bash
./deploy.sh up --cti yeti                    # or --cti opencti
(cd examples/terraform/cti && cp ../../../out/terraform/provider.tf \
   ../../../out/terraform/secrets.auto.tfvars . && tofu init && tofu apply)
./deploy.sh cti-seed --mocker-org ../Mocker/org.yaml
podman restart cti-sync                      # sync now rather than within 15 min
mocker start --org ../Mocker/org.yaml --fluentd-url http://localhost:9880
mocker inject iam-key-k8s-pivot-exfil --speed 5
```

Then:

- Discover on `fluentd-*` with `tags : "cti-match"` shows the CloudTrail,
  Kubernetes audit and network flow events from the `198.51.100.x` attacker
  IPs, each with `threat.enrichments`. Benign events have no `threat` field.
- Within about 10 minutes, Security → Alerts shows alerts from the
  `cti_ip_match` rule (`CTI - IP indicator match`). It runs every 5 minutes
  over the last 65 minutes, so events older than that are not matched.

Things worth knowing:

- **Memory.** OpenCTI brings its own OpenSearch, Redis, RabbitMQ, MinIO,
  a worker and connectors; the script warns below 8 GB free (it idles around
  3 GB here). YETI idles around 1.5 GB; the script warns below 4 GB free.
- **AVX.** On x86_64, YETI's ArangoDB 3.11 needs a CPU with AVX. Without it
  the script falls back to ArangoDB 3.8.9 and says so.
- **YETI's databases have no passwords.** ArangoDB and Redis in the YETI
  profile run without authentication. They are not published on the host,
  but any container on the lab's compose network can reach them.
- **Plain HTTP inside.** `cti-sync` talks to a bundled platform over plain
  HTTP on the compose network. The UIs are published on `127.0.0.1` only:
  OpenCTI on <http://127.0.0.1:8080>, YETI on <http://127.0.0.1:8081>.
  Logins are in `./deploy.sh creds`.
- **External platforms on this host.** `localhost` inside `cti-sync` is the
  container itself. Point `--cti-url` at `host.containers.internal` (Podman),
  `host.docker.internal` (Docker Desktop) or the host's LAN IP.
- **abuse.ch.** ThreatFox and URLhaus have required an Auth-Key since
  21 Oct 2026, so those feeds stay off without `--cti-feed-key`. The key ends
  up in the connector feed URL and can show up in the connectors' error logs.
- **The token file.** `secrets/cti_token` belongs to the `cti-sync` uid
  (10001). Under rootless Podman that is a subuid, so read it with
  `podman unshare cat secrets/cti_token`.
- **Switching modes.** `up` stops and removes the containers of a platform
  the new mode doesn't use: `--cti yeti` after `--cti opencti` removes
  OpenCTI's, the reverse removes YETI's, and `--cti none` also removes
  `cti-sync`. Volumes are kept, so switching back resumes with the old data
  (`clean` removes them). Elasticsearch, Kibana and Fluentd are not touched.
  `cti-sync` notices that the platform or URL changed and starts with a full
  sync, which also deletes the previous platform's indicators from
  `ti-indicators`.
- **Forcing a full resync.** Normally not needed (see above, and every
  `CTI_FULL_RESYNC` seconds). To force one now, delete the saved state and
  restart: `podman exec cti-sync rm -f /state/state.json && podman restart
  cti-sync` (or the `docker` equivalents). Removing the `cti-sync` container
  and its `ctisyncstate` volume does the same.

### Hunting enriched events

Each enriched event carries the hits twice:

- `threat.enrichments`: the ECS form, one object per hit (`indicator`,
  `feed`, `matched.{atomic,field,type}`). It is a `nested` field, so KQL needs
  the nested syntax and Discover, ES|QL and Lens can't use it as columns.
- `cti.match.*`: flat copies for everyday use. `atomic`, `field`, `feed`,
  `indicator_type` and `confidence` are deduplicated keyword lists; `count`
  is the number of hits.

KQL in Discover (data view `fluentd-*`):

```text
# every enriched event
tags : "cti-match"

# flat fields: easiest, and usable as columns
cti.match.atomic : "198.51.100.23"
cti.match.field : "destination.ip"            # the event talked TO a listed address
cti.match.feed : "yeti" and cti.match.count >= 2

# nested form: conditions inside { } must hold on the SAME hit
threat.enrichments : { matched.atomic : "198.51.100.23" }
threat.enrichments : { matched.field : "source.ip" and feed.name : "opencti" }
threat.enrichments : { indicator.confidence : "High" }
```

ES|QL (Discover → ES|QL, or `POST _query`):

```esql
FROM fluentd-*
| WHERE cti.match.count > 0
| EVAL atomic = cti.match.atomic::keyword, field = cti.match.field::keyword
| STATS events = COUNT(*), last_seen = MAX(@timestamp) BY atomic, field
| SORT events DESC
```

```esql
// who used AWS from a listed IP, and how
FROM fluentd-mocker-aws-cloudtrail-*
| WHERE cti.match.count > 0
| STATS calls = COUNT(*) BY `userIdentity.userName.keyword`, `eventName.keyword`
| SORT calls DESC
```

`cti.match.*` exists on events ingested after the CTI example was applied.
The field types (`keyword`, and `ip`/`keyword`/`date` under
`threat.enrichments`) apply from the next daily index. The daily index that
was current when you applied the example keeps dynamic types (text +
`.keyword`), and nothing deletes it for you, so the data view shows a type
conflict on those fields until you delete it. KQL doesn't mind. In ES|QL,
convert the string fields with `::keyword` when a query spans both kinds of
index, as above (`examples/terraform/cti/test/esql-generations.sh` checks
these queries against both).

Detection rules built on these fields are listed in
[`examples/terraform/cti/README.md`](examples/terraform/cti/README.md).

Behaviour rules for every Mocker technique and campaign, independent of CTI,
are in [`examples/terraform/detections/`](examples/terraform/detections/README.md),
with a coverage test that injects each campaign and scores the rules.

## Podman (openSUSE Tumbleweed and friends)

The script detects Podman automatically, including behind the `podman-docker`
shim, and adapts. Override with `--engine podman` or `--engine docker` if the
guess is wrong.

```bash
sudo zypper install podman podman-docker docker-compose
systemctl --user enable --now podman.socket
export DOCKER_HOST="unix:///run/user/$(id -u)/podman/podman.sock"
./deploy.sh
```

Real Compose v2 over the Podman socket is the best-supported combination, so
the script prefers it when `DOCKER_HOST` is set, falling back to
`podman compose` and then `podman-compose`. The fallbacks handle
`depends_on: condition: service_healthy` poorly, but the script sequences
services and polls health itself, so it works either way.

Three things get adjusted automatically:

**Memory locking.** Rootless Podman cannot raise `RLIMIT_MEMLOCK` above your
user's hard limit, so `bootstrap.memory_lock=true` fails Elasticsearch's
bootstrap check and the node exits. When rootless is detected the script sets
`bootstrap.memory_lock=false` and writes a `compose.override.yml` clamping the
ulimit to your actual limit. It tells you it's done this. To lock memory
properly instead, either run rootful (`sudo ./deploy.sh`) or raise the limit:

```bash
sudo mkdir -p /etc/systemd/system/user@$(id -u).service.d
printf '[Service]\nLimitMEMLOCK=infinity\n' | sudo tee \
  /etc/systemd/system/user@$(id -u).service.d/memlock.conf
sudo systemctl daemon-reload && loginctl terminate-user $(id -un)
```

Disabling swap achieves the same end, which is what memory locking is for.

**SELinux.** Tumbleweed installs from snapshot 20250211 onward default to
SELinux enforcing; older installs kept AppArmor, so which you have depends on
when you installed. If `getenforce` reports `Enforcing`, bind mounts get a `,z`
relabel — without it the containers get permission denied on `certs/` and the
keystores. Named volumes are left alone, as they should be.

**Cleanup.** Rootless Podman maps container UID 1000 to a subuid on the host,
so the certificates end up owned by an ID your user can't unlink. `clean` runs
`podman unshare rm -rf` before falling back to a plain `rm`.

Two things are *not* handled for you:

- `vm.max_map_count` is a host kernel setting and needs root whichever engine
  you use. The script warns; the fix is in the warning.
- **Podman has no fluentd log driver.** `--log-driver=fluentd` is Docker-only.
  Log to journald and read it with `fluent-plugin-systemd`, or forward from
  inside the application. `podman run --log-driver=journald --log-opt tag=myapp`
  plus a `@type systemd` source is the usual route.

If your user has no subuid range (rare on openSUSE, but it happens after some
migrations), rootless containers won't start at all:

```bash
sudo usermod --add-subuids 100000-165535 --add-subgids 100000-165535 "$USER"
podman system migrate
```

## Caveats

- **Single node means a yellow cluster.** Any index with a replica stays
  unassigned. That's expected; set `number_of_replicas: 0` in your templates
  if the yellow status bothers you.
- **API keys are returned once.** The Terraform key lives in
  `out/terraform/api_key`. `clean` destroys it, and it can't be recovered —
  only re-issued.
- **`--heap` should be at most half of `--mem-limit`**, and both well under
  host RAM. The defaults assume a machine with 8 GB or more.
- **This is a single-node deployment.** It's the right shape for a lab, a
  detection-engineering sandbox or a small internal stack, but it has no
  redundancy and no snapshot repository configured.
