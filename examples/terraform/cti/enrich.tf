# One match policy per indicator kind. execute = true builds the enrich index
# at create time; cti-sync re-executes the policies after each sync that
# changed something.

locals {
  ti_enrich_policies = {
    "ti-ip"          = "threat.indicator.ip"
    "ti-domain"      = "threat.indicator.url.domain"
    "ti-url"         = "threat.indicator.url.full"
    "ti-hash-sha256" = "threat.indicator.file.hash.sha256"
    "ti-hash-md5"    = "threat.indicator.file.hash.md5"
    "ti-hash-sha1"   = "threat.indicator.file.hash.sha1"
  }
}

resource "elasticstack_elasticsearch_enrich_policy" "ti" {
  for_each = local.ti_enrich_policies

  name          = each.key
  policy_type   = "match"
  indices       = [elasticstack_elasticsearch_index.ti_indicators.name]
  match_field   = each.value
  enrich_fields = ["threat.indicator", "threat.feed", "labels"]
  execute       = true

  depends_on = [elasticstack_elasticsearch_index.ti_indicators]
}
