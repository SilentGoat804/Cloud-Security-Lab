variable "name" {
  type = string
}

variable "trusted_admin_user" {
  type = string
}

variable "require_mfa_to_assume" {
  type = bool
}

variable "app_log_retention_days" {
  type = number
}

variable "create_audit_targets" {
  type = bool
}

variable "app_log_kms_key_arn" {
  type    = string
  default = null
}
