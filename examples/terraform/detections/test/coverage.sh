#!/usr/bin/env bash
# Inject Mocker campaigns and score the detection rules against Mocker's own
# ground truth (mocker.attack_id on the source events of each alert).
#
# Usage:
#   ES_PASSWORD=... test/coverage.sh ES_URL CA USER --mocker PATH_TO_MOCKER_BIN \
#       [--speed N] [--benign-minutes M] [--campaigns a,b,...] [--no-cti] [--control-port P]
#
# Mocker must already be running (`mocker start ...`). The script:
#   1. injects each campaign in turn (default: all in expected.json);
#   2. waits until the rules have run on them (alert count stable for 6 min,
#      at least 11 min after the last injection, 30 min at most);
#   3. prints which rule alerted on which technique, which campaign rules
#      fired, and which CTI rules fired, against test/expected.json;
#   4. lists false positives: alerts whose source events don't all carry
#      mocker.attack_id;
#   5. with --benign-minutes M, waits M minutes with no injections and
#      checks that no Mocker or CTI rule alerts on that traffic.
# Exit status 0 only if every expectation holds and there are no false
# positives.
set -euo pipefail

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 3 ]] || usage
ES_URL="${1%/}"; CA="$2"; USER_NAME="$3"; shift 3
MOCKER=""; SPEED=10; BENIGN=0; CAMPAIGNS=""; CTI=1; PORT=8791
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mocker) MOCKER="$2"; shift 2 ;;
    --speed) SPEED="$2"; shift 2 ;;
    --benign-minutes) BENIGN="$2"; shift 2 ;;
    --campaigns) CAMPAIGNS="$2"; shift 2 ;;
    --control-port) PORT="$2"; shift 2 ;;
    --no-cti) CTI=0; shift ;;
    *) usage ;;
  esac
done
PASS="${ES_PASSWORD:-}"
[[ -n "$PASS" ]] || { echo "set ES_PASSWORD" >&2; exit 2; }
[[ -x "$MOCKER" ]] || { echo "--mocker must point to the mocker executable" >&2; exit 2; }
for bin in curl jq; do command -v "$bin" >/dev/null || { echo "$bin is required" >&2; exit 2; }; done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPECTED="$HERE/expected.json"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
umask 077
curlrc_escape() { local v="${1//\\/\\\\}"; printf '%s' "${v//\"/\\\"}"; }
printf 'user = "%s:%s"\n' "$(curlrc_escape "$USER_NAME")" "$(curlrc_escape "$PASS")" > "$TMP/curlrc"
es() { curl -sS --fail-with-body -K "$TMP/curlrc" --cacert "$CA" -H 'Content-Type: application/json' "$@"; }
mocker() { "$MOCKER" "$@" --control-port "$PORT"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
ALERTS=".alerts-security.alerts-default"
TAGS='["Mocker","CTI","cti"]'

if [[ -z "$CAMPAIGNS" ]]; then CAMPAIGNS="$(jq -r '.campaigns|keys|join(",")' "$EXPECTED")"; fi
IFS=',' read -ra CAMPAIGN_LIST <<<"$CAMPAIGNS"

mocker status >/dev/null || { echo "Mocker is not running (mocker start ...)" >&2; exit 2; }

# Alerts (excluding sequence building blocks) from our rules since $1, as
# JSON lines {rule, ancestors:[{index,id}]}.
alerts_since() {
  es "$ES_URL/$ALERTS/_search?size=10000" -d '{
    "_source": ["kibana.alert.rule.name", "kibana.alert.ancestors"],
    "query": {"bool": {
      "filter": [{"range": {"@timestamp": {"gte": "'"$1"'"}}},
                 {"terms": {"kibana.alert.rule.tags": '"$TAGS"'}}],
      "must_not": {"exists": {"field": "kibana.alert.building_block_type"}}}}}' \
  | jq -c '.hits.hits[] | {alert: ._id, rule: ._source["kibana.alert.rule.name"],
           anc: [._source["kibana.alert.ancestors"][]? | select(.type == "event") | {_index: .index, _id: .id}]}'
}

# Adds .events: [{attack, ts}] to each alert line (one _mget for all).
resolve() {
  local lines="$1"
  [[ -s "$lines" ]] || { : > "$2"; return; }
  jq -s '{docs: [.[].anc[]] | unique}' "$lines" > "$TMP/mget.json"
  es "$ES_URL/_mget?_source_includes=mocker.attack_id,@timestamp" -d @"$TMP/mget.json" \
    | jq -c '[.docs[] | {key: "\(._index)/\(._id)", value: {attack: ._source.mocker.attack_id, ts: ._source["@timestamp"]}}] | from_entries' > "$TMP/docs.json"
  jq -c --slurpfile d "$TMP/docs.json" '. + {events: [.anc[] | $d[0]["\(._index)/\(._id)"] // {attack: null, ts: null}]}' "$lines" > "$2"
}

# ---------------------------------------------------------------- inject
T0="$(now)"
echo "== injecting ${#CAMPAIGN_LIST[@]} campaign(s) at speed $SPEED (T0 $T0)"
for c in "${CAMPAIGN_LIST[@]}"; do
  mocker inject "$c" --speed "$SPEED" >/dev/null
  for _ in $(seq 120); do
    [[ "$(mocker status | jq -r .active_campaign)" == null ]] && break
    sleep 2
  done
  echo "   $c"
done
T_INJECTED=$(date +%s)

# ---------------------------------------------------------------- wait
echo "== waiting for the rules to run"
last=-1; stable_since=$(date +%s)
while :; do
  n=$(alerts_since "$T0" | wc -l)
  t=$(date +%s)
  if [[ $n -ne $last ]]; then last=$n; stable_since=$t; fi
  if (( t - T_INJECTED >= 660 && t - stable_since >= 360 )); then break; fi
  if (( t - T_INJECTED >= 1800 )); then echo "   (30 min cap reached)"; break; fi
  printf '   %s alerts, %ss since injection\n' "$n" $(( t - T_INJECTED ))
  sleep 60
done

alerts_since "$T0" > "$TMP/alerts.jsonl"
resolve "$TMP/alerts.jsonl" "$TMP/scored.jsonl"
# Keep alerts about events from this run only. Timestamps are compared as
# epoch seconds: as strings, "…:07.749+00:00" sorts before "…:07Z".
EPOCH='def epoch: if . == null then 0 else sub("\\.[0-9]+"; "") | sub("(\\+00:00|Z)$"; "Z") | fromdateiso8601 end;'
jq -c --arg t0 "$T0" "$EPOCH"' ($t0 | epoch) as $s | select(any(.events[]; (.ts | epoch) >= $s))' "$TMP/scored.jsonl" > "$TMP/run.jsonl"

fail=0
# ---------------------------------------------------------------- techniques
echo "== techniques (rule alerted on an event of that technique)"
injected_ids="$(es "$ES_URL/fluentd-*/_search?size=0" -d '{"query":{"range":{"@timestamp":{"gte":"'"$T0"'"}}},
  "aggs":{"a":{"terms":{"field":"mocker.attack_id.keyword","size":100}}}}' | jq -c '[.aggregations.a.buckets[].key]')"
while IFS=$'\t' read -r tech rule; do
  if ! jq -e --arg t "$tech" 'index($t) != null' <<<"$injected_ids" >/dev/null; then continue; fi
  if [[ -z "$rule" ]]; then printf '   -  %-10s (no standalone rule expected)\n' "$tech"; continue; fi
  if jq -e -s --arg t "$tech" --arg r "$rule" 'any(.[]; .rule == $r and any(.events[]; .attack == $t))' "$TMP/run.jsonl" >/dev/null; then
    printf '   ok %-10s %s\n' "$tech" "$rule"
  else
    printf '   XX %-10s %s\n' "$tech" "$rule"; fail=1
  fi
done < <(jq -r '.techniques | to_entries[] | if (.value|length) == 0 then [.key, ""] | @tsv else .key as $k | .value[] | [$k, .] | @tsv end' "$EXPECTED")

# ---------------------------------------------------------------- campaigns
echo "== campaign rules (alerts expected = campaigns listing the rule)"
want="$(jq -c --arg c "$CAMPAIGNS" '($c | split(",")) as $sel | [.campaigns | to_entries[] | select(.key as $k | $sel | index($k)) | .value[]] | group_by(.) | map({key: .[0], value: length}) | from_entries' "$EXPECTED")"
while IFS=$'\t' read -r rule n; do
  got=$(jq -s --arg r "$rule" '[.[] | select(.rule == $r)] | length' "$TMP/run.jsonl")
  if [[ $got -eq $n ]]; then printf '   ok %s (%s)\n' "$rule" "$got"; else printf '   XX %s (got %s, want %s)\n' "$rule" "$got" "$n"; fail=1; fi
done < <(jq -r 'to_entries[] | [.key, .value] | @tsv' <<<"$want")

# ---------------------------------------------------------------- CTI
if [[ $CTI -eq 1 ]]; then
  echo "== CTI rules (at least one alert)"
  while IFS=$'\t' read -r kind rule; do
    got=$(jq -s --arg r "$rule" '[.[] | select(.rule == $r)] | length' "$TMP/run.jsonl")
    if [[ $got -gt 0 ]]; then printf '   ok %s (%s)\n' "$rule" "$got"
    elif [[ $kind == optional ]]; then printf '   -  %s (0, optional)\n' "$rule"
    else printf '   XX %s (0)\n' "$rule"; fail=1; fi
  done < <(jq -r '(.cti_rules[] | ["required", .]), (.cti_rules_optional[] | ["optional", .]) | @tsv' "$EXPECTED")
fi

# ---------------------------------------------------------------- false positives
fp() { jq -c 'select(.events | length == 0 or any(.[]; .attack == null)) | {rule, alert}' "$1"; }
echo "== false positives (alert on an event without mocker.attack_id)"
fp "$TMP/run.jsonl" > "$TMP/fp.jsonl" || true
if [[ -s "$TMP/fp.jsonl" ]]; then sed 's/^/   XX /' "$TMP/fp.jsonl"; fail=1; else echo "   none"; fi

# ---------------------------------------------------------------- benign
if [[ $BENIGN -gt 0 ]]; then
  T1="$(now)"
  echo "== benign-only traffic for $BENIGN min (T1 $T1), then one more rule interval"
  sleep $(( BENIGN * 60 + 360 ))
  alerts_since "$T1" > "$TMP/b.jsonl"
  resolve "$TMP/b.jsonl" "$TMP/b-scored.jsonl"
  jq -c --arg t1 "$T1" "$EPOCH"' ($t1 | epoch) as $s | select(any(.events[]; (.ts | epoch) >= $s))' "$TMP/b-scored.jsonl" > "$TMP/b-run.jsonl"
  fp "$TMP/b-run.jsonl" > "$TMP/b-fp.jsonl" || true
  if [[ -s "$TMP/b-fp.jsonl" ]]; then sed 's/^/   XX /' "$TMP/b-fp.jsonl"; fail=1; else echo "   no alerts on benign traffic"; fi
fi

if [[ $fail -eq 0 ]]; then echo "PASS"; else echo "FAIL"; fi
exit $fail
