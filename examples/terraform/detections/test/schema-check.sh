#!/usr/bin/env bash
# Fresh-lab check: run every EQL and ES|QL rule (tags Mocker / CTI) against
# indices that hold only benign Mocker events, plus the schema placeholder
# indices (fluentd-schema-*). EQL and ES|QL reject fields no index maps, so
# on a lab where no campaign has run yet a rule can fail with "Unknown
# column"; this check proves the placeholders prevent that.
#
# Usage: ES_PASSWORD=... test/schema-check.sh ES_URL KIBANA_URL CA USER
# Creates and deletes throwaway indices schemacheck-*. Needs one benign
# event of each Mocker source somewhere in fluentd-mocker-* to copy.
set -euo pipefail
[[ $# -eq 4 ]] || { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
ES_URL="${1%/}"; KB_URL="${2%/}"; CA="$3"; USER_NAME="$4"
PASS="${ES_PASSWORD:-}"; [[ -n "$PASS" ]] || { echo "set ES_PASSWORD" >&2; exit 2; }
TMP="$(mktemp -d)"; umask 077
curlrc_escape() { local v="${1//\\/\\\\}"; printf '%s' "${v//\"/\\\"}"; }
printf 'user = "%s:%s"\n' "$(curlrc_escape "$USER_NAME")" "$(curlrc_escape "$PASS")" > "$TMP/curlrc"
es() { curl -sS -K "$TMP/curlrc" --cacert "$CA" -H 'Content-Type: application/json' "$@"; }
kb() { curl -sS -K "$TMP/curlrc" --cacert "$CA" -H 'kbn-xsrf: true' "$@"; }
# shellcheck disable=SC2329  # invoked via trap
cleanup() { es -X DELETE "$ES_URL/schemacheck-*" >/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

# Copy one benign event per source (no mocker.attack_id) into schemacheck-*.
for src in aws-cloudtrail k8s-audit network-flow; do
  es "$ES_URL/fluentd-mocker-$src-*/_search?size=1" -d '{"query":{"bool":{"must_not":[{"exists":{"field":"mocker.attack_id"}},{"exists":{"field":"cti.match"}},{"exists":{"field":"requestObject"}}]}}}' \
    | jq -c '.hits.hits[0]._source // empty | del(.threat, .cti, .tags)' > "$TMP/$src.json"
  [[ -s "$TMP/$src.json" ]] || { echo "no benign $src event found" >&2; exit 2; }
  es -X PUT "$ES_URL/schemacheck-$src/_doc/1?refresh=true" -d @"$TMP/$src.json" >/dev/null
done
TARGET="schemacheck-*,fluentd-schema-*"

fail=0
kb -G "$KB_URL/api/detection_engine/rules/_find" --data-urlencode per_page=500 \
  | jq -c '.data[] | select((.tags | index("Mocker")) or (.tags | index("CTI"))) | select(.type == "eql" or .type == "esql") | {name, type, query}' > "$TMP/rules.jsonl"
while IFS= read -r r; do
  name=$(jq -r .name <<<"$r"); type=$(jq -r .type <<<"$r")
  if [[ $type == eql ]]; then
    jq -c '{query: .query, size: 1}' <<<"$r" | es "$ES_URL/$TARGET/_eql/search?allow_no_indices=true" -d @- > "$TMP/out.json"
  else
    jq -c --arg t "$TARGET" '{query: (.query | sub("FROM fluentd-\\*"; "FROM " + $t))}' <<<"$r" | es "$ES_URL/_query" -d @- > "$TMP/out.json"
  fi
  if jq -e '.error' "$TMP/out.json" >/dev/null; then
    echo "FAIL $name: $(jq -r '.error.root_cause[0].reason // .error.reason' "$TMP/out.json" | tr '\n' ' ' | cut -c1-200)"; fail=1
  else
    echo "PASS $name"
  fi
done < "$TMP/rules.jsonl"
[[ $fail -eq 0 ]] && echo "all rules run on a benign-only lab" || echo "some rules fail on a benign-only lab"
exit $fail
