# Technique rules on Mocker's CloudTrail events (native CloudTrail fields).
# Fields are dynamically mapped (text + .keyword): KQL equality works on the
# text field, wildcards and EQL comparisons use .keyword.

locals {
  ct_rule_defaults = {
    interval = "5m"
    from     = "now-65m"
  }
}

resource "elasticstack_kibana_security_detection_rule" "t1562_008_stop_logging" {
  name        = "Mocker - CloudTrail logging stopped or deleted"
  description = "StopLogging, DeleteTrail or an UpdateTrail call: an attacker blinding audit logging. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"cloudtrail.amazonaws.com\" and eventName : (\"StopLogging\" or \"DeleteTrail\" or \"UpdateTrail\")"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0005", name = "Defense Evasion", reference = "${local.attack}/tactics/TA0005/" }
    technique = [{ id = "T1562", name = "Impair Defenses", reference = "${local.attack}/techniques/T1562/",
    subtechnique = [{ id = "T1562.008", name = "Disable or Modify Cloud Logs", reference = "${local.attack}/techniques/T1562/008/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1562_001_guardduty_disabled" {
  name        = "Mocker - GuardDuty detector disabled or deleted"
  description = "A GuardDuty detector is switched off (UpdateDetector with enable=false) or deleted. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"guardduty.amazonaws.com\" and (eventName : \"DeleteDetector\" or (eventName : \"UpdateDetector\" and requestParameters.enable : false))"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0005", name = "Defense Evasion", reference = "${local.attack}/tactics/TA0005/" }
    technique = [{ id = "T1562", name = "Impair Defenses", reference = "${local.attack}/techniques/T1562/",
    subtechnique = [{ id = "T1562.001", name = "Disable or Modify Tools", reference = "${local.attack}/techniques/T1562/001/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1537_bucket_acl_foreign_grant" {
  name        = "Mocker - S3 bucket shared outside the organisation"
  description = "PutBucketAcl granting access to a principal that is not one of the organisation's accounts, or to everyone. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = <<-KQL
    eventSource : "s3.amazonaws.com" and eventName : "PutBucketAcl" and (
      (requestParameters.AccessControlPolicy.AccessControlList.Grant.Grantee.ID : *
        and not requestParameters.AccessControlPolicy.AccessControlList.Grant.Grantee.ID : (${local.org_accounts_kql}))
      or requestParameters.AccessControlPolicy.AccessControlList.Grant.Grantee.URI.keyword : (*AllUsers or *AuthenticatedUsers)
    )
  KQL
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0010", name = "Exfiltration", reference = "${local.attack}/tactics/TA0010/" }
    technique = [{ id = "T1537", name = "Transfer Data to Cloud Account", reference = "${local.attack}/techniques/T1537/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1098_001_create_access_key" {
  name        = "Mocker - IAM access key created"
  description = "CreateAccessKey: new long-lived credentials for an IAM user. Rare in normal operations; review who created it and for whom. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"iam.amazonaws.com\" and eventName : \"CreateAccessKey\""
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "medium"
  risk_score  = 47
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0003", name = "Persistence", reference = "${local.attack}/tactics/TA0003/" }
    technique = [{ id = "T1098", name = "Account Manipulation", reference = "${local.attack}/techniques/T1098/",
    subtechnique = [{ id = "T1098.001", name = "Additional Cloud Credentials", reference = "${local.attack}/techniques/T1098/001/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1531_delete_other_users_key" {
  name        = "Mocker - IAM access key of another user deleted"
  description = "DeleteAccessKey on a user other than the caller: locking someone out. Managed by Terraform (examples/terraform/detections)."
  # ES|QL rather than EQL: EQL can't compare two fields with each other.
  type       = "esql"
  language   = "esql"
  query      = <<-ESQL
    FROM fluentd-* METADATA _id, _index, _version
    | WHERE `eventName.keyword` == "DeleteAccessKey"
      AND `requestParameters.userName.keyword` IS NOT NULL
      AND `requestParameters.userName.keyword` != `userIdentity.userName.keyword`
  ESQL
  interval   = local.ct_rule_defaults.interval
  from       = local.ct_rule_defaults.from
  severity   = "medium"
  risk_score = 47
  enabled    = true
  tags       = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0040", name = "Impact", reference = "${local.attack}/tactics/TA0040/" }
    technique = [{ id = "T1531", name = "Account Access Removal", reference = "${local.attack}/techniques/T1531/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1548_005_self_granted_policy" {
  name        = "Mocker - IAM user grants itself an inline policy"
  description = "PutUserPolicy where the target user is the caller: self-escalation. Managed by Terraform (examples/terraform/detections)."
  # ES|QL rather than EQL: EQL can't compare two fields with each other.
  type       = "esql"
  language   = "esql"
  query      = <<-ESQL
    FROM fluentd-* METADATA _id, _index, _version
    | WHERE `eventName.keyword` == "PutUserPolicy"
      AND `requestParameters.userName.keyword` == `userIdentity.userName.keyword`
  ESQL
  interval   = local.ct_rule_defaults.interval
  from       = local.ct_rule_defaults.from
  severity   = "high"
  risk_score = 73
  enabled    = true
  tags       = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0004", name = "Privilege Escalation", reference = "${local.attack}/tactics/TA0004/" }
    technique = [{ id = "T1548", name = "Abuse Elevation Control Mechanism", reference = "${local.attack}/techniques/T1548/",
    subtechnique = [{ id = "T1548.005", name = "Temporary Elevated Cloud Access", reference = "${local.attack}/techniques/T1548/005/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1525_lambda_code_updated" {
  name        = "Mocker - Lambda function code replaced"
  description = "UpdateFunctionCode*: a function's code is replaced outside the deployment pipeline. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"lambda.amazonaws.com\" and eventName.keyword : UpdateFunctionCode*"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "medium"
  risk_score  = 47
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0003", name = "Persistence", reference = "${local.attack}/tactics/TA0003/" }
    technique = [{ id = "T1525", name = "Implant Internal Image", reference = "${local.attack}/techniques/T1525/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1195_002_codebuild_source_changed" {
  name        = "Mocker - CodeBuild project source changed"
  description = "UpdateProject changing a CodeBuild project's source location: the build now pulls code from somewhere else. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"codebuild.amazonaws.com\" and eventName : \"UpdateProject\" and requestParameters.source.location : *"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0001", name = "Initial Access", reference = "${local.attack}/tactics/TA0001/" }
    technique = [{ id = "T1195", name = "Supply Chain Compromise", reference = "${local.attack}/techniques/T1195/",
    subtechnique = [{ id = "T1195.002", name = "Compromise Software Supply Chain", reference = "${local.attack}/techniques/T1195/002/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1486_sse_c_copy" {
  name        = "Mocker - S3 objects re-encrypted with a customer key"
  description = "CopyObject with SSE-C (customer-provided key) headers: objects rewritten with a key the organisation doesn't hold, a cloud ransomware pattern. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"s3.amazonaws.com\" and eventName : \"CopyObject\" and requestParameters.x-amz-server-side-encryption-customer-algorithm : *"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "critical"
  risk_score  = 99
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0040", name = "Impact", reference = "${local.attack}/tactics/TA0040/" }
    technique = [{ id = "T1486", name = "Data Encrypted for Impact", reference = "${local.attack}/techniques/T1486/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1485_copied_then_deleted" {
  name        = "Mocker - S3 object rewritten then deleted"
  description = "The same user copies (rewrites) an S3 object and then deletes that same object within 30 minutes: the original is destroyed after being re-encrypted or moved, the last step of cloud ransomware. Managed by Terraform (examples/terraform/detections)."
  type        = "eql"
  language    = "eql"
  index       = ["fluentd-*"]
  query       = <<-EQL
    sequence by userIdentity.userName.keyword, requestParameters.bucketName.keyword, requestParameters.key.keyword with maxspan=30m
      [any where eventName.keyword == "CopyObject"]
      [any where eventName.keyword in ("DeleteObject", "DeleteObjects")]
  EQL
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0040", name = "Impact", reference = "${local.attack}/tactics/TA0040/" }
    technique = [{ id = "T1485", name = "Data Destruction", reference = "${local.attack}/techniques/T1485/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1070_004_cloudtrail_log_deleted" {
  name        = "Mocker - CloudTrail log file deleted from S3"
  description = "DeleteObject on a CloudTrail log file (key under AWSLogs/.../CloudTrail/): removing the audit trail. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"s3.amazonaws.com\" and eventName : (\"DeleteObject\" or \"DeleteObjects\") and requestParameters.key.keyword : AWSLogs/*/CloudTrail/*"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0005", name = "Defense Evasion", reference = "${local.attack}/tactics/TA0005/" }
    technique = [{ id = "T1070", name = "Indicator Removal", reference = "${local.attack}/techniques/T1070/",
    subtechnique = [{ id = "T1070.004", name = "File Deletion", reference = "${local.attack}/techniques/T1070/004/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1530_versions_then_get" {
  name        = "Mocker - S3 object versions listed then downloaded"
  description = "The same user lists a bucket's object versions and then downloads from that bucket within 10 minutes: bulk collection, including older versions. Managed by Terraform (examples/terraform/detections)."
  type        = "eql"
  language    = "eql"
  index       = ["fluentd-*"]
  query       = <<-EQL
    sequence by userIdentity.userName.keyword, requestParameters.bucketName.keyword with maxspan=10m
      [any where eventName.keyword == "ListObjectVersions"]
      [any where eventName.keyword == "GetObject"]
  EQL
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "medium"
  risk_score  = 47
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0009", name = "Collection", reference = "${local.attack}/tactics/TA0009/" }
    technique = [{ id = "T1530", name = "Data from Cloud Storage", reference = "${local.attack}/techniques/T1530/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1528_assume_privileged_role" {
  name        = "Mocker - IAM user assumes a privileged role"
  description = "An IAM user calls AssumeRole on a role matching privileged_role_patterns (for example an EKS or account admin role), obtaining tokens with more power than its own. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"sts.amazonaws.com\" and eventName : \"AssumeRole\" and userIdentity.type : \"IAMUser\" and requestParameters.roleArn.keyword : (${local.priv_roles_kql})"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "medium"
  risk_score  = 47
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0006", name = "Credential Access", reference = "${local.attack}/tactics/TA0006/" }
    technique = [{ id = "T1528", name = "Steal Application Access Token", reference = "${local.attack}/techniques/T1528/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1552_005_instance_creds_outside" {
  name        = "Mocker - EC2 instance credentials used from outside"
  description = "An instance-role session (session name i-...) calls AWS from an IP outside the internal ranges and corporate egress: stolen IMDS credentials. Calls from AWS service hostnames are ignored. Managed by Terraform (examples/terraform/detections)."
  type        = "esql"
  language    = "esql"
  query       = <<-ESQL
    FROM fluentd-* METADATA _id, _index, _version
    | WHERE `userIdentity.type.keyword` == "AssumedRole" AND `userIdentity.arn.keyword` LIKE "*:assumed-role/*/i-*"
    | EVAL src = TO_IP(`sourceIPAddress.keyword`)
    | WHERE src IS NOT NULL AND NOT CIDR_MATCH(src, ${local.esql_trusted})
  ESQL
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0006", name = "Credential Access", reference = "${local.attack}/tactics/TA0006/" }
    technique = [{ id = "T1552", name = "Unsecured Credentials", reference = "${local.attack}/techniques/T1552/",
    subtechnique = [{ id = "T1552.005", name = "Cloud Instance Metadata API", reference = "${local.attack}/techniques/T1552/005/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1078_004_whoami_from_outside" {
  name        = "Mocker - GetCallerIdentity from an unexpected IP"
  description = "sts:GetCallerIdentity (\"whoami\", typically the first call made with stolen keys) from an IP outside the internal ranges and corporate egress. Managed by Terraform (examples/terraform/detections)."
  type        = "esql"
  language    = "esql"
  query       = <<-ESQL
    FROM fluentd-* METADATA _id, _index, _version
    | WHERE `eventName.keyword` == "GetCallerIdentity"
    | EVAL src = TO_IP(`sourceIPAddress.keyword`)
    | WHERE src IS NOT NULL AND NOT CIDR_MATCH(src, ${local.esql_trusted})
  ESQL
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "medium"
  risk_score  = 47
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0001", name = "Initial Access", reference = "${local.attack}/tactics/TA0001/" }
    technique = [{ id = "T1078", name = "Valid Accounts", reference = "${local.attack}/techniques/T1078/",
    subtechnique = [{ id = "T1078.004", name = "Cloud Accounts", reference = "${local.attack}/techniques/T1078/004/" }] }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1567_002_put_to_foreign_bucket" {
  name        = "Mocker - Upload to a bucket outside the organisation"
  description = "PutObject into a bucket whose name doesn't match the organisation's bucket patterns (variable org_bucket_patterns). Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "eventSource : \"s3.amazonaws.com\" and eventName : \"PutObject\" and requestParameters.bucketName.keyword : * and not requestParameters.bucketName.keyword : (${local.org_buckets_kql})"
  interval    = local.ct_rule_defaults.interval
  from        = local.ct_rule_defaults.from
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0010", name = "Exfiltration", reference = "${local.attack}/tactics/TA0010/" }
    technique = [{ id = "T1567", name = "Exfiltration Over Web Service", reference = "${local.attack}/techniques/T1567/",
    subtechnique = [{ id = "T1567.002", name = "Exfiltration to Cloud Storage", reference = "${local.attack}/techniques/T1567/002/" }] }]
  }]
}
