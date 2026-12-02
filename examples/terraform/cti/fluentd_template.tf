# Hooks enrichment into every Fluentd index: new fluentd-* indices run
# cti-enrich as their default pipeline. Existing daily indices keep their
# settings; the template applies from the next daily index.
#
# The ECS fields are typed with dynamic templates rather than fixed
# properties. A fixed `source` object mapping would reject documents whose
# `source` is a plain string, such as Docker's fluentd log driver records
# (`"source": "stdout"`); a dynamic template only applies when the field
# actually arrives as source.ip / destination.ip / threat.enrichments.
# ignore_malformed keeps a non-IP value (e.g. "source.ip": "unknown" from some
# other shipper) in _source instead of rejecting the whole document.

resource "elasticstack_elasticsearch_index_template" "fluentd_cti" {
  name           = "fluentd-cti"
  index_patterns = ["fluentd-*"]
  priority       = 300

  template {
    settings = jsonencode({
      "index.default_pipeline" = elasticstack_elasticsearch_ingest_pipeline.cti_enrich.name
    })

    mappings = jsonencode({
      dynamic_templates = [
        { source_ip = { path_match = "source.ip", mapping = { type = "ip", ignore_malformed = true } } },
        { destination_ip = { path_match = "destination.ip", mapping = { type = "ip", ignore_malformed = true } } },
        { threat_enrichments = { path_match = "threat.enrichments", match_mapping_type = "object", mapping = { type = "nested" } } },
        # Typed enrichment subfields (instead of dynamic text + .keyword).
        { threat_enrichments_ip = { path_match = "threat.enrichments.indicator.ip", mapping = { type = "ip", ignore_malformed = true } } },
        { threat_enrichments_dates = { path_match = "threat.enrichments.*_at", mapping = { type = "date", ignore_malformed = true } } },
        { threat_enrichments_strings = { path_match = "threat.enrichments.*", match_mapping_type = "string", mapping = { type = "keyword", ignore_above = 1024 } } },
        # Flat copies written by cti-enrich (cti.match.*).
        { cti_match_count = { path_match = "cti.match.count", mapping = { type = "integer", ignore_malformed = true } } },
        { cti_match_strings = { path_match = "cti.match.*", match_mapping_type = "string", mapping = { type = "keyword", ignore_above = 1024 } } },
      ]
    })
  }
}
