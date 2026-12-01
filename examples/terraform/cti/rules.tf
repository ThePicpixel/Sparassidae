# Indicator-match rule: alert when an event's source or destination IP is a
# known indicator in ti-indicators.

resource "elasticstack_kibana_security_detection_rule" "cti_ip_match" {
  name        = "CTI - IP indicator match"
  description = "Event source.ip or destination.ip matches an IP indicator synced into ti-indicators. Managed by Terraform (examples/terraform/cti)."
  type        = "threat_match"

  index    = ["fluentd-*"]
  query    = "*"
  language = "kuery"

  threat_index          = [elasticstack_elasticsearch_index.ti_indicators.name]
  threat_query          = "@timestamp >= \"now-30d/d\""
  threat_indicator_path = "threat.indicator"

  # Entries inside one threat_mapping block are AND'd; separate blocks are
  # OR'd.
  threat_mapping = [
    {
      entries = [{
        field = "source.ip"
        type  = "mapping"
        value = "threat.indicator.ip"
      }]
    },
    {
      entries = [{
        field = "destination.ip"
        type  = "mapping"
        value = "threat.indicator.ip"
      }]
    },
  ]

  interval   = "5m"
  from       = "now-65m"
  severity   = "high"
  risk_score = 73
  enabled    = true
  tags       = ["cti", "terraform"]
}
