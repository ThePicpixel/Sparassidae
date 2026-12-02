# Technique rules on Mocker's Kubernetes audit events.

resource "elasticstack_kibana_security_detection_rule" "t1610_privileged_pod" {
  name        = "Mocker - Pod created with host namespaces or privileged"
  description = "A pod created with hostPID, hostNetwork or hostIPC, or a privileged container: a foothold that can escape to the node. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = <<-KQL
    verb : "create" and objectRef.resource : "pods" and (
      requestObject.spec.hostPID : true or requestObject.spec.hostNetwork : true or requestObject.spec.hostIPC : true
      or requestObject.spec.containers.securityContext.privileged : true
    )
  KQL
  interval    = "5m"
  from        = "now-65m"
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0002", name = "Execution", reference = "${local.attack}/tactics/TA0002/" }
    technique = [{ id = "T1610", name = "Deploy Container", reference = "${local.attack}/techniques/T1610/" }]
  }]
}

resource "elasticstack_kibana_security_detection_rule" "t1496_miner_pod" {
  name        = "Mocker - Pod created with a cryptominer image"
  description = "A pod created from an image matching miner_image_patterns. Managed by Terraform (examples/terraform/detections)."
  type        = "query"
  language    = "kuery"
  index       = ["fluentd-*"]
  query       = "verb : \"create\" and objectRef.resource : \"pods\" and requestObject.spec.containers.image.keyword : (${local.miner_images_kql})"
  interval    = "5m"
  from        = "now-65m"
  severity    = "high"
  risk_score  = 73
  enabled     = true
  tags        = local.common_tags
  threat = [{
    framework = "MITRE ATT&CK"
    tactic    = { id = "TA0040", name = "Impact", reference = "${local.attack}/tactics/TA0040/" }
    technique = [{ id = "T1496", name = "Resource Hijacking", reference = "${local.attack}/techniques/T1496/" }]
  }]
}
