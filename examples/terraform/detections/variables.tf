# Lab-specific values. Defaults come from Mocker's org.yaml (`network`,
# `aws_accounts`); change them to match your own estate. None of these name
# an attacker value.

variable "internal_cidrs" {
  description = "Internal address ranges (Mocker: network.internal_cidr)."
  type        = list(string)
  default     = ["10.42.0.0/16"]
}

variable "corporate_egress_ips" {
  description = "Public IPs the organisation's own traffic comes from (Mocker: network.corporate_egress_ips)."
  type        = list(string)
  default     = ["203.0.113.5"]
}

variable "saas_ips" {
  description = "Known SaaS endpoints internal hosts talk to (Mocker: network.saas_ips)."
  type        = list(string)
  default     = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]
}

variable "aws_account_ids" {
  description = "The organisation's own AWS account IDs (Mocker: aws_accounts[].account_id)."
  type        = list(string)
  default     = ["111122223333"]
}

variable "org_bucket_patterns" {
  description = "Name patterns of the organisation's own S3 buckets (KQL wildcards)."
  type        = list(string)
  default     = ["example-corp-*"]
}

variable "backup_bucket_patterns" {
  description = "Name patterns of buckets holding backups (KQL wildcards)."
  type        = list(string)
  default     = ["*backup*"]
}

variable "privileged_role_patterns" {
  description = "Role ARN patterns that count as privileged (KQL wildcards)."
  type        = list(string)
  default     = ["*admin*"]
}

locals {
  attack = "https://attack.mitre.org"

  # Trusted source ranges as CIDRs for ES|QL CIDR_MATCH (bare IPs become /32).
  trusted_cidrs = [for c in concat(var.internal_cidrs, var.corporate_egress_ips) : strcontains(c, "/") ? c : "${c}/32"]
  esql_trusted  = join(", ", [for c in local.trusted_cidrs : "\"${c}\""])

  org_accounts_kql   = join(" or ", [for a in var.aws_account_ids : "\"${a}\""])
  org_buckets_kql    = join(" or ", var.org_bucket_patterns)
  backup_buckets_kql = join(" or ", var.backup_bucket_patterns)
  priv_roles_kql     = join(" or ", var.privileged_role_patterns)

  common_tags = ["Mocker", "terraform"]
}

variable "miner_image_patterns" {
  description = "Container image patterns of known cryptominers (KQL wildcards)."
  type        = list(string)
  default     = ["*xmrig*", "*minerd*", "*cpuminer*", "*nicehash*"]
}

variable "large_flow_bytes" {
  description = "Bytes sent in one flow above which an outbound transfer to an unknown address is suspicious. Mocker's benign flows stay under 20 kB."
  type        = number
  default     = 50000000
}

locals {
  miner_images_kql = join(" or ", var.miner_image_patterns)
  # Destinations an internal host is expected to talk to.
  known_dst_cidrs = [for c in concat(var.internal_cidrs, var.saas_ips) : strcontains(c, "/") ? c : "${c}/32"]
  esql_known_dst  = join(", ", [for c in local.known_dst_cidrs : "\"${c}\""])
  esql_internal   = join(", ", [for c in var.internal_cidrs : "\"${c}\""])
}
