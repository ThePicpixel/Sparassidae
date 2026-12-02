# EQL and ES|QL reject fields no index maps. cti.match.* only exists once an
# event has matched an indicator, so this empty index maps the fields the CTI
# rules read (same types as the fluentd-cti template), letting them run on a
# lab with no hits yet. See examples/terraform/detections/test/schema-check.sh.

resource "elasticstack_elasticsearch_index" "cti_schema" {
  name                = "fluentd-schema-cti"
  number_of_shards    = 1
  number_of_replicas  = 0
  deletion_protection = false

  mappings = jsonencode({
    dynamic = false
    properties = {
      cti = { properties = { match = { properties = {
        atomic         = { type = "keyword", ignore_above = 1024 }
        field          = { type = "keyword", ignore_above = 1024 }
        feed           = { type = "keyword", ignore_above = 1024 }
        indicator_type = { type = "keyword", ignore_above = 1024 }
        confidence     = { type = "keyword", ignore_above = 1024 }
        count          = { type = "long" }
      } } } }
      eventName    = { type = "text", fields = { keyword = { type = "keyword", ignore_above = 256 } } }
      userIdentity = { properties = { userName = { type = "text", fields = { keyword = { type = "keyword", ignore_above = 256 } } } } }
    }
  })
}
