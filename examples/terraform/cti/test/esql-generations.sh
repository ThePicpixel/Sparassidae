#!/usr/bin/env bash
# Run the README's ES|QL hunting queries over two daily-index generations:
# one created before this example's template (cti.match.* dynamically mapped:
# count long, strings text + .keyword) and one created after (template
# types). Creates and deletes fluentd-gencheck-old / fluentd-gencheck-new.
#
# Usage: ES_PASSWORD=... test/esql-generations.sh ES_URL CA USER
set -euo pipefail
[[ $# -eq 3 ]] || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
ES_URL="${1%/}"; CA="$2"; USER_NAME="$3"
PASS="${ES_PASSWORD:-}"; [[ -n "$PASS" ]] || { echo "set ES_PASSWORD" >&2; exit 2; }
TMP="$(mktemp -d)"; umask 077
curlrc_escape() { local v="${1//\\/\\\\}"; printf '%s' "${v//\"/\\\"}"; }
printf 'user = "%s:%s"\n' "$(curlrc_escape "$USER_NAME")" "$(curlrc_escape "$PASS")" > "$TMP/curlrc"
es() { curl -sS -K "$TMP/curlrc" --cacert "$CA" -H 'Content-Type: application/json' "$@"; }
# shellcheck disable=SC2329  # invoked via trap
cleanup() { es -X DELETE "$ES_URL/fluentd-gencheck-old,fluentd-gencheck-new?ignore_unavailable=true" >/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

doc='{"@timestamp":"2026-12-02T00:00:00Z","eventName":"GetObject","userIdentity":{"userName":"u1"},
      "cti":{"match":{"atomic":["198.51.100.23"],"field":["source.ip"],"feed":["test"],"count":1}}}'
tk='{"type":"text","fields":{"keyword":{"type":"keyword","ignore_above":256}}}'
# Old generation: what dynamic mapping produced before the template.
es -X PUT "$ES_URL/fluentd-gencheck-old" -d '{"settings":{"index.default_pipeline":"_none","number_of_replicas":0},
  "mappings":{"properties":{"cti":{"properties":{"match":{"properties":{
    "atomic":'"$tk"',"field":'"$tk"',"feed":'"$tk"',"count":{"type":"long"}}}}}}}}' >/dev/null
# New generation: whatever the fluentd-cti template gives.
es -X PUT "$ES_URL/fluentd-gencheck-new" -d '{"settings":{"index.default_pipeline":"_none","number_of_replicas":0}}' >/dev/null
for i in old new; do es -X PUT "$ES_URL/fluentd-gencheck-$i/_doc/1?refresh=true" -d "$doc" >/dev/null; done

fail=0
run() {
  jq -n --arg q "$1" '{query: $q}' | es "$ES_URL/_query" -d @- > "$TMP/out.json"
  if jq -e '.error' "$TMP/out.json" >/dev/null; then
    echo "FAIL $2: $(jq -r '.error.root_cause[0].reason // .error.reason' "$TMP/out.json" | tr '\n' ' ' | cut -c1-240)"; fail=1
  elif [[ "$(jq '.values | length' "$TMP/out.json")" -lt 1 ]]; then
    echo "FAIL $2: no rows"; fail=1
  else echo "PASS $2"; fi
}
run 'FROM fluentd-gencheck-* | WHERE cti.match.count > 0 | EVAL atomic = cti.match.atomic::keyword, field = cti.match.field::keyword | STATS events = COUNT(*), last_seen = MAX(@timestamp) BY atomic, field | SORT events DESC' "stats by atomic/field"
# shellcheck disable=SC2016  # backticks are ES|QL quoting
run 'FROM fluentd-gencheck-* | WHERE cti.match.count > 0 | STATS calls = COUNT(*) BY `userIdentity.userName.keyword`, `eventName.keyword` | SORT calls DESC' "stats by user/event"
exit $fail
