variable "name" {
  type = string
}

variable "vpc_cidr" {
  type = string
}

variable "az_count" {
  type = number
}

variable "enable_nat_gateway" {
  type = bool
}

variable "app_port" {
  type = number
}

variable "db_port" {
  type = number
}

variable "flow_log_retention_days" {
  type = number
}

variable "flow_log_kms_key_arn" {
  type    = string
  default = null
}
