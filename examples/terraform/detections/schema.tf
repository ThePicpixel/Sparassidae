# EQL and ES|QL reject a field that no index in fluentd-* maps ("Unknown
# column"). Mocker's benign traffic never produces fields such as
# requestParameters.roleArn or requestObject.spec.hostPID, so until a
# campaign has run, the rules that use them would fail on every execution.
# This empty index maps those fields with the same types dynamic mapping
# gives real events (text + .keyword, boolean, long), so the rules run
# cleanly on a fresh lab and no type conflict appears once real events
# arrive. test/schema-check.sh verifies it.

locals {
  text_kw = { type = "text", fields = { keyword = { type = "keyword", ignore_above = 256 } } }
}

resource "elasticstack_elasticsearch_index" "detections_schema" {
  name                = "fluentd-schema-mocker-detections"
  number_of_shards    = 1
  number_of_replicas  = 0
  deletion_protection = false

  mappings = jsonencode({
    dynamic = false
    properties = {
      eventName       = local.text_kw
      eventSource     = local.text_kw
      sourceIPAddress = local.text_kw
      sourceIPs       = local.text_kw
      userIdentity = { properties = {
        type     = local.text_kw
        userName = local.text_kw
        arn      = local.text_kw
      } }
      requestParameters = { properties = {
        userName                                          = local.text_kw
        roleArn                                           = local.text_kw
        bucketName                                        = local.text_kw
        key                                               = local.text_kw
        source                                            = { properties = { location = local.text_kw } }
        "x-amz-server-side-encryption-customer-algorithm" = local.text_kw
      } }
      verb      = local.text_kw
      objectRef = { properties = { resource = local.text_kw } }
      requestObject = { properties = { spec = { properties = {
        hostPID    = { type = "boolean" }
        containers = { properties = { image = local.text_kw } }
      } } } }
      # Zeek's literal "id.orig_h" keys are stored as the object id.orig_h.
      id = { properties = {
        orig_h = local.text_kw
        resp_h = local.text_kw
        resp_p = { type = "long" }
      } }
      orig_bytes = { type = "long" }
    }
  })
}
