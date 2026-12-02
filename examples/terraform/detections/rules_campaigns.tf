# One EQL sequence rule per Mocker campaign. Each step reuses the signal of a
# technique rule (see rules_*.tf). Steps are joined on the same user, bucket
# or attacker IP; a sequence can join different fields per step
# (`[a] by f1 [b] by f2`), which lets a chain cross CloudTrail
# (sourceIPAddress), Kubernetes audit (sourceIPs) and flows (id.resp_h).
# EQL can't do CIDR checks on these text-mapped IP fields, so "from outside"
# conditions are left to the technique rules. EQL also rejects fields that
# no index maps, so the host-pod step checks hostPID only (the only host
# namespace flag Mocker sends); the KQL technique rule checks all of them.

locals {
  priv_roles_eql  = join(", ", [for p in var.privileged_role_patterns : "\"${p}\""])
  org_buckets_eql = join(", ", [for p in var.org_bucket_patterns : "\"${p}\""])
  miner_eql       = join(", ", [for p in var.miner_image_patterns : "\"${p}\""])

  # Reusable step conditions.
  step = {
    assume_priv   = "eventName.keyword == \"AssumeRole\" and requestParameters.roleArn.keyword like~ (${local.priv_roles_eql})"
    host_pod      = "verb.keyword == \"create\" and objectRef.resource.keyword == \"pods\" and requestObject.spec.hostPID == true"
    miner_pod     = "verb.keyword == \"create\" and objectRef.resource.keyword == \"pods\" and requestObject.spec.containers.image.keyword like~ (${local.miner_eql})"
    big_flow      = "orig_bytes >= ${var.large_flow_bytes}"
    acl_change    = "eventName.keyword == \"PutBucketAcl\""
    stop_logging  = "eventName.keyword in (\"StopLogging\", \"DeleteTrail\")"
    del_key       = "eventName.keyword == \"DeleteAccessKey\""
    del_ct_log    = "eventName.keyword in (\"DeleteObject\", \"DeleteObjects\") and requestParameters.key.keyword like \"AWSLogs/*/CloudTrail/*\""
    list_versions = "eventName.keyword == \"ListObjectVersions\""
    sse_c_copy    = "eventName.keyword == \"CopyObject\" and `requestParameters.x-amz-server-side-encryption-customer-algorithm.keyword` != null"
    delete_obj    = "eventName.keyword in (\"DeleteObject\", \"DeleteObjects\")"
    self_policy   = "eventName.keyword == \"PutUserPolicy\""
    create_key    = "eventName.keyword == \"CreateAccessKey\""
    imds_flow     = "id.resp_h.keyword == \"169.254.169.254\""
    instance_call = "userIdentity.type.keyword == \"AssumedRole\" and userIdentity.arn.keyword like \"*:assumed-role/*/i-*\""
    gd_disabled   = "eventName.keyword in (\"UpdateDetector\", \"DeleteDetector\") and eventSource.keyword == \"guardduty.amazonaws.com\""
    cicd_source   = "eventName.keyword == \"UpdateProject\" and requestParameters.source.location.keyword != null"
    lambda_code   = "eventName.keyword like \"UpdateFunctionCode*\""
    foreign_put   = "eventName.keyword == \"PutObject\" and not requestParameters.bucketName.keyword like~ (${local.org_buckets_eql})"
  }

  campaigns = {
    "iam-key-k8s-pivot-exfil" = {
      description = "Stolen IAM keys used to assume an EKS admin role, deploy a host-namespace pod, then a large transfer to the same address the API calls came from."
      query       = <<-EQL
        sequence with maxspan=30m
          [any where ${local.step.assume_priv}] by sourceIPAddress.keyword
          [any where ${local.step.host_pod}] by sourceIPs.keyword
          [any where ${local.step.big_flow}] by id.resp_h.keyword
      EQL
      tactic      = ["TA0006", "Credential Access"]
      technique   = ["T1041", "Exfiltration Over C2 Channel"]
    }
    "logging-disabled-exfil" = {
      description = "The same user stops CloudTrail logging, then changes a bucket ACL."
      query       = <<-EQL
        sequence by userIdentity.userName.keyword with maxspan=30m
          [any where ${local.step.stop_logging}]
          [any where ${local.step.acl_change}]
      EQL
      tactic      = ["TA0010", "Exfiltration"]
      technique   = ["T1537", "Transfer Data to Cloud Account"]
    }
    "post-incident-cleanup" = {
      description = "The same user deletes an access key, then deletes CloudTrail log files."
      query       = <<-EQL
        sequence by userIdentity.userName.keyword with maxspan=30m
          [any where ${local.step.del_key}]
          [any where ${local.step.del_ct_log}]
      EQL
      tactic      = ["TA0005", "Defense Evasion"]
      technique   = ["T1070", "Indicator Removal"]
    }
    "s3-ransomware" = {
      description = "The same user, on the same bucket: lists object versions, rewrites objects with a customer-provided key, then deletes objects."
      query       = <<-EQL
        sequence by userIdentity.userName.keyword, requestParameters.bucketName.keyword with maxspan=30m
          [any where ${local.step.list_versions}]
          [any where ${local.step.sse_c_copy}]
          [any where ${local.step.delete_obj}]
      EQL
      tactic      = ["TA0040", "Impact"]
      technique   = ["T1486", "Data Encrypted for Impact"]
    }
    "iam-privesc-chain" = {
      description = "The same user grants itself an inline policy, assumes a privileged role, creates an access key, then changes a bucket ACL."
      query       = <<-EQL
        sequence by userIdentity.userName.keyword with maxspan=30m
          [any where ${local.step.self_policy}]
          [any where ${local.step.assume_priv}]
          [any where ${local.step.create_key}]
          [any where ${local.step.acl_change}]
      EQL
      tactic      = ["TA0004", "Privilege Escalation"]
      technique   = ["T1548", "Abuse Elevation Control Mechanism"]
    }
    "imds-ssrf-privesc" = {
      description = "A flow to the instance metadata service, then API calls with an EC2 instance-role session. Flows and CloudTrail share no field, so the steps are not joined: the rule only orders them in time."
      query       = <<-EQL
        sequence with maxspan=10m
          [any where ${local.step.imds_flow}]
          [any where ${local.step.instance_call}]
      EQL
      tactic      = ["TA0006", "Credential Access"]
      technique   = ["T1552", "Unsecured Credentials"]
    }
    "eks-cryptojacking" = {
      description = "A cryptominer pod is created and then GuardDuty is disabled. Kubernetes and CloudTrail users differ, so the two steps are joined on the source IP (Kubernetes sourceIPs, CloudTrail sourceIPAddress)."
      query       = <<-EQL
        sequence with maxspan=30m
          [any where ${local.step.miner_pod}] by sourceIPs.keyword
          [any where ${local.step.gd_disabled}] by sourceIPAddress.keyword
      EQL
      tactic      = ["TA0040", "Impact"]
      technique   = ["T1496", "Resource Hijacking"]
    }
    "cicd-supply-chain" = {
      description = "A CodeBuild project's source is changed, then a privileged role is assumed and a host-namespace pod deployed. The CodeBuild change comes from a different address and identity than the later steps, so nothing joins them: the rule only orders them in time."
      query       = <<-EQL
        sequence with maxspan=30m
          [any where ${local.step.cicd_source}]
          [any where ${local.step.assume_priv}]
          [any where ${local.step.host_pod}]
      EQL
      tactic      = ["TA0001", "Initial Access"]
      technique   = ["T1195", "Supply Chain Compromise"]
    }
    "lambda-backdoor-persistence" = {
      description = "From the same address: an access key is created, a Lambda function's code replaced, then data uploaded to a bucket outside the organisation."
      query       = <<-EQL
        sequence by sourceIPAddress.keyword with maxspan=30m
          [any where ${local.step.create_key}]
          [any where ${local.step.lambda_code}]
          [any where ${local.step.foreign_put}]
      EQL
      tactic      = ["TA0003", "Persistence"]
      technique   = ["T1525", "Implant Internal Image"]
    }
  }
}

resource "elasticstack_kibana_security_detection_rule" "campaign" {
  for_each = local.campaigns

  name        = "Mocker campaign - ${each.key}"
  description = "${each.value.description} Managed by Terraform (examples/terraform/detections)."
  type        = "eql"
  language    = "eql"
  index       = ["fluentd-*"]
  query       = each.value.query

  interval   = "5m"
  from       = "now-65m"
  severity   = "critical"
  risk_score = 90
  enabled    = true
  tags       = concat(local.common_tags, ["campaign"])

  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = each.value.tactic[0], name = each.value.tactic[1], reference = "${local.attack}/tactics/${each.value.tactic[0]}/" }
    technique = [{ id = each.value.technique[0], name = each.value.technique[1], reference = "${local.attack}/techniques/${each.value.technique[0]}/" }]
  }]
}
