# Technique rules on Mocker's Zeek-style network flows. id.orig_h / id.resp_h
# are dynamically mapped as text, so IP-range checks use ES|QL TO_IP +
# CIDR_MATCH on the .keyword subfields.

resource "elasticstack_kibana_security_detection_rule" "t1041_large_outbound_transfer" {
  name        = "Mocker - Large outbound transfer to an unknown address"
  description = "An internal host sends more than large_flow_bytes in one flow to an address outside internal_cidrs and saas_ips. Managed by Terraform (examples/terraform/detections)."
  type        = "esql"
  language    = "esql"
  query       = <<-ESQL
    FROM fluentd-* METADATA _id, _index, _version
    | WHERE orig_bytes >= ${var.large_flow_bytes}
    | EVAL src = TO_IP(`id.orig_h.keyword`), dst = TO_IP(`id.resp_h.keyword`)
    | WHERE src IS NOT NULL AND dst IS NOT NULL
      AND CIDR_MATCH(src, ${local.esql_internal})
      AND NOT CIDR_MATCH(dst, ${local.esql_known_dst})
  ESQL
  interval    = "5m"
  from        = "now-65m"
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0010", name = "Exfiltration", reference = "${local.attack}/tactics/TA0010/" }
    technique = [{ id = "T1041", name = "Exfiltration Over C2 Channel", reference = "${local.attack}/techniques/T1041/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1190_inbound_from_external" {
  name        = "Mocker - Inbound connection from an external address"
  description = "A flow from an address outside internal_cidrs and corporate_egress_ips to an internal host: something on the internet reached an internal service. Managed by Terraform (examples/terraform/detections)."
  type        = "esql"
  language    = "esql"
  query       = <<-ESQL
    FROM fluentd-* METADATA _id, _index, _version
    | WHERE `id.orig_h.keyword` IS NOT NULL
    | EVAL src = TO_IP(`id.orig_h.keyword`), dst = TO_IP(`id.resp_h.keyword`)
    | WHERE src IS NOT NULL AND dst IS NOT NULL
      AND CIDR_MATCH(dst, ${local.esql_internal})
      AND NOT CIDR_MATCH(src, ${local.esql_trusted})
  ESQL
  interval    = "5m"
  from        = "now-65m"
  severity    = "medium"
  risk_score  = 47
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0001", name = "Initial Access", reference = "${local.attack}/tactics/TA0001/" }
    technique = [{ id = "T1190", name = "Exploit Public-Facing Application", reference = "${local.attack}/techniques/T1190/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1552_005_imds_flow" {
  name        = "Mocker - Connection to the cloud instance metadata service"
  description = "A flow to 169.254.169.254 (IMDS). Normal for an instance's own agents, suspicious from an application or pod; tune with exceptions for your hosts. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "id.resp_h : \"169.254.169.254\""
  interval    = "5m"
  from        = "now-65m"
  severity    = "low"
  risk_score  = 21
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0006", name = "Credential Access", reference = "${local.attack}/tactics/TA0006/" }
    technique = [{ id = "T1552", name = "Unsecured Credentials", reference = "${local.attack}/techniques/T1552/",
    subtechnique = [{ id = "T1552.005", name = "Cloud Instance Metadata API", reference = "${local.attack}/techniques/T1552/005/" }] }]
  }]
}
