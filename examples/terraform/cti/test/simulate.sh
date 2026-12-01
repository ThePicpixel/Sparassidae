#!/usr/bin/env bash
# Run every test/cases/*.json through the cti-enrich pipeline with _simulate
# and assert the result with jq.
#
# Usage:
#   test/simulate.sh ES_URL CA USER [PASS]
#   ES_PASSWORD=... test/simulate.sh ES_URL CA USER     # keeps PASS off argv
#
# Each case is {"index": "...", "source": {...}, "expect": {"<jq expr>": <value>}}.
# A case passes when the simulated document has no error and every
# `(<jq expr>) == <value>` holds on its _source.
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "usage: $0 ES_URL CA USER [PASS]   (or set ES_PASSWORD)" >&2
  exit 2
fi

ES_URL="${1%/}"
CA="$2"
USER_NAME="$3"
PASS="${4:-${ES_PASSWORD:-}}"
if [[ -z "$PASS" ]]; then
  echo "no password: pass it as the 4th argument or set ES_PASSWORD" >&2
  exit 2
fi

for bin in curl jq; do
  command -v "$bin" >/dev/null || { echo "$bin is required" >&2; exit 2; }
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Credentials go through a curl config file so they never show up in `ps`.
umask 077
curlrc_escape() { local v="${1//\\/\\\\}"; printf '%s' "${v//\"/\\\"}"; }
printf 'user = "%s:%s"\n' "$(curlrc_escape "$USER_NAME")" "$(curlrc_escape "$PASS")" > "$TMP/curlrc"

failures=0
for case_file in "$HERE"/cases/*.json; do
  name="$(basename "$case_file" .json)"

  jq '{docs: [{_index: .index, _source: .source}]}' "$case_file" > "$TMP/body.json"
  if ! curl -sS --fail-with-body -K "$TMP/curlrc" --cacert "$CA" \
      -H 'Content-Type: application/json' \
      -X POST "$ES_URL/_ingest/pipeline/cti-enrich/_simulate" \
      --data-binary "@$TMP/body.json" > "$TMP/resp.json"; then
    echo "FAIL $name request: $(head -c 400 "$TMP/resp.json")"
    failures=$((failures + 1))
    continue
  fi

  if jq -e '.docs[0].error != null' "$TMP/resp.json" >/dev/null; then
    echo "FAIL $name .error: $(jq -c '.docs[0].error.reason' "$TMP/resp.json")"
    failures=$((failures + 1))
    continue
  fi
  jq '.docs[0].doc._source' "$TMP/resp.json" > "$TMP/doc.json"

  case_ok=1
  while IFS= read -r entry; do
    path="$(jq -r '.key' <<<"$entry")"
    want="$(jq -c '.value' <<<"$entry")"
    if ! jq -e --argjson want "$want" "($path) == \$want" "$TMP/doc.json" >/dev/null 2>&1; then
      got="$(jq -c "$path" "$TMP/doc.json" 2>&1 || true)"
      echo "FAIL $name $path (want $want, got $got)"
      case_ok=0
    fi
  done < <(jq -c '.expect | to_entries[]' "$case_file")

  if [[ $case_ok -eq 1 ]]; then
    echo "PASS $name"
  else
    failures=$((failures + 1))
  fi
done

if [[ $failures -gt 0 ]]; then
  echo "$failures case(s) failed"
  exit 1
fi
echo "all cases passed"
