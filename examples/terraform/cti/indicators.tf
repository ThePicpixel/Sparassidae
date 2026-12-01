# Indicator index written by cti-sync. cti-sync never creates it, so the
# mapping below is always the one in force (dynamic: false keeps stray fields
# out of the mapping; they stay in _source).

resource "elasticstack_elasticsearch_index_template" "ti_indicators" {
  name           = "ti-indicators"
  index_patterns = ["ti-indicators*"]
  priority       = 500

  template {
    mappings = jsonencode({
      dynamic = false
      properties = {
        "@timestamp" = { type = "date" }
        threat = {
          properties = {
            indicator = {
              properties = {
                type        = { type = "keyword" }
                ip          = { type = "ip" }
                confidence  = { type = "keyword" }
                first_seen  = { type = "date" }
                modified_at = { type = "date" }
                url = {
                  properties = {
                    domain = { type = "keyword" }
                    full   = { type = "keyword" }
                  }
                }
                file = {
                  properties = {
                    hash = {
                      properties = {
                        sha256 = { type = "keyword" }
                        md5    = { type = "keyword" }
                        sha1   = { type = "keyword" }
                      }
                    }
                  }
                }
                marking = {
                  properties = {
                    tlp = { type = "keyword" }
                  }
                }
              }
            }
          }
        }
        cti = {
          properties = {
            platform    = { type = "keyword" }
            source_id   = { type = "keyword" }
            sync_run    = { type = "keyword" }
            valid_until = { type = "date" }
          }
        }
      }
    })
  }
}

resource "elasticstack_elasticsearch_index" "ti_indicators" {
  name = "ti-indicators"

  # A lab example: let `terraform destroy` remove the index. Set this to true
  # (or drop it) if the indicators should survive a destroy.
  deletion_protection = false

  depends_on = [elasticstack_elasticsearch_index_template.ti_indicators]
}
