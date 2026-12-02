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

# ---------------------------------------------------------------------------
# Rules on the enrichment itself. They read the flat cti.match.* fields that
# cti-enrich writes (see pipelines/cti-enrich.json), so they only see events
# ingested after this example was applied. Today's daily index maps these
# fields dynamically (text + .keyword); from the next daily index they are
# keyword. The queries below work on both.

locals {
  attack_ref = "https://attack.mitre.org"
}

resource "elasticstack_kibana_security_detection_rule" "cti_outbound_flow" {
  name        = "CTI - Outbound connection to a CTI-listed address"
  description = "A network flow whose destination IP is a known indicator: an internal host talking out to a listed address (C2 or exfiltration). Managed by Terraform (examples/terraform/cti)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "cti.match.field : \"destination.ip\" and id.orig_h : *"

  interval   = "5m"
  from       = "now-65m"
  severity   = "high"
  risk_score = 73
  enabled    = true
  tags       = ["CTI", "Mocker", "terraform"]

  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0011", name = "Command and Control", reference = "${local.attack_ref}/tactics/TA0011/" }
    technique = [{ id = "T1071", name = "Application Layer Protocol", reference = "${local.attack_ref}/techniques/T1071/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "cti_sensitive_cloud_api" {
  name        = "CTI - Sensitive cloud API call from a CTI-listed IP"
  description = "A CloudTrail call to IAM, STS, CloudTrail or GuardDuty, or an S3 write, made from an IP that is a known indicator. Managed by Terraform (examples/terraform/cti)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = <<-KQL
    cti.match.field : "source.ip" and eventSource : * and (
      eventSource : ("iam.amazonaws.com" or "sts.amazonaws.com" or "cloudtrail.amazonaws.com" or "guardduty.amazonaws.com")
      or (eventSource : "s3.amazonaws.com" and eventName : ("PutBucketAcl" or "PutBucketPolicy" or "PutObject" or "CopyObject" or "DeleteObject" or "DeleteBucket"))
    )
  KQL

  interval   = "5m"
  from       = "now-65m"
  severity   = "high"
  risk_score = 73
  enabled    = true
  tags       = ["CTI", "Mocker", "terraform"]

  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0001", name = "Initial Access", reference = "${local.attack_ref}/tactics/TA0001/" }
    technique = [{
      id           = "T1078", name = "Valid Accounts", reference = "${local.attack_ref}/techniques/T1078/"
      subtechnique = [{ id = "T1078.004", name = "Cloud Accounts", reference = "${local.attack_ref}/techniques/T1078/004/" }]
    }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "cti_k8s_api_access" {
  name        = "CTI - Kubernetes API access from a CTI-listed IP"
  description = "A Kubernetes audit event, not refused by the API server, whose source IP is a known indicator. Managed by Terraform (examples/terraform/cti)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "cti.match.field : \"source.ip\" and verb : * and objectRef.resource : * and not responseStatus.code >= 400"

  interval   = "5m"
  from       = "now-65m"
  severity   = "high"
  risk_score = 73
  enabled    = true
  tags       = ["CTI", "Mocker", "terraform"]

  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0001", name = "Initial Access", reference = "${local.attack_ref}/tactics/TA0001/" }
    technique = [{ id = "T1078", name = "Valid Accounts", reference = "${local.attack_ref}/techniques/T1078/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "cti_high_confidence" {
  name        = "CTI - High-confidence indicator hit"
  description = "Any event matching an indicator the CTI platform scores High (score 70 or more). YETI indicators carry no score (confidence \"Not Specified\"), so this rule fires on OpenCTI data. Managed by Terraform (examples/terraform/cti)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "cti.match.confidence : \"High\""

  interval   = "5m"
  from       = "now-65m"
  severity   = "critical"
  risk_score = 99
  enabled    = true
  tags       = ["CTI", "terraform"]
}

resource "elasticstack_kibana_security_detection_rule" "cti_new_user_from_listed_ip" {
  name        = "CTI - First activity of a user from a CTI-listed IP"
  description = "The first CloudTrail call, within the history window, by a given user from a given CTI-listed source IP. Managed by Terraform (examples/terraform/cti)."
  type        = "new_terms"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "cti.match.field : \"source.ip\" and userIdentity.userName : *"

  # .keyword subfields exist on every daily index (dynamic mapping), so the
  # terms are aggregatable whether or not the index predates this example.
  new_terms_fields     = ["userIdentity.userName.keyword", "sourceIPAddress.keyword"]
  history_window_start = "now-7d"

  interval   = "5m"
  from       = "now-65m"
  severity   = "medium"
  risk_score = 47
  enabled    = true
  tags       = ["CTI", "Mocker", "terraform"]

  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0001", name = "Initial Access", reference = "${local.attack_ref}/tactics/TA0001/" }
    technique = [{
      id           = "T1078", name = "Valid Accounts", reference = "${local.attack_ref}/techniques/T1078/"
      subtechnique = [{ id = "T1078.004", name = "Cloud Accounts", reference = "${local.attack_ref}/techniques/T1078/004/" }]
    }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "cti_then_data_movement" {
  name        = "CTI - CTI-listed IP followed by data movement"
  description = "A user seen from a CTI-listed IP then changes a bucket ACL, or copies, uploads or deletes S3 objects, within 30 minutes. Correlates on the CloudTrail user; network flows carry no user, so a large outbound transfer can't be part of the chain (see CTI - Outbound connection to a CTI-listed address). Managed by Terraform (examples/terraform/cti)."
  type        = "eql"
  language    = "eql"
  index       = ["fluentd-*"]
  query       = <<-EQL
    sequence by userIdentity.userName.keyword with maxspan=30m
      [any where cti.match.count >= 1 and userIdentity.userName.keyword != null]
      [any where eventName.keyword in ("PutBucketAcl", "CopyObject", "PutObject", "DeleteObject")]
  EQL

  interval   = "5m"
  from       = "now-65m"
  severity   = "high"
  risk_score = 73
  enabled    = true
  tags       = ["CTI", "Mocker", "terraform"]

  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0010", name = "Exfiltration", reference = "${local.attack_ref}/tactics/TA0010/" }
    technique = [{ id = "T1537", name = "Transfer Data to Cloud Account", reference = "${local.attack_ref}/techniques/T1537/" }]
  }]
}
