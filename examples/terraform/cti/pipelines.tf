# Ingest pipelines. Bodies live in pipelines/*.json so they can be read and
# tested (test/simulate.sh) without Terraform.
#
# Every pipeline depends on all six enrich policies: Elasticsearch rejects a
# pipeline whose enrich processor names a policy that has never been
# executed, and cti-enrich calls the normalizers by name.

locals {
  pipeline_bodies = {
    "cti-normalize-network-flow" = jsondecode(file("${path.module}/pipelines/normalize-network-flow.json"))
    "cti-normalize-cloudtrail"   = jsondecode(file("${path.module}/pipelines/normalize-cloudtrail.json"))
    "cti-normalize-k8s-audit"    = jsondecode(file("${path.module}/pipelines/normalize-k8s-audit.json"))
  }
  cti_enrich_body = jsondecode(file("${path.module}/pipelines/cti-enrich.json"))
}

resource "elasticstack_elasticsearch_ingest_pipeline" "normalize" {
  for_each = local.pipeline_bodies

  name        = each.key
  description = each.value.description
  processors  = [for p in each.value.processors : jsonencode(p)]
  on_failure  = [for p in each.value.on_failure : jsonencode(p)]

  depends_on = [elasticstack_elasticsearch_enrich_policy.ti]
}

resource "elasticstack_elasticsearch_ingest_pipeline" "cti_enrich" {
  name        = "cti-enrich"
  description = local.cti_enrich_body.description
  processors  = [for p in local.cti_enrich_body.processors : jsonencode(p)]
  on_failure  = [for p in local.cti_enrich_body.on_failure : jsonencode(p)]

  depends_on = [
    elasticstack_elasticsearch_enrich_policy.ti,
    elasticstack_elasticsearch_ingest_pipeline.normalize,
  ]
}
