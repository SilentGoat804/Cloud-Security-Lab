variable "aws_region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "ap-southeast-2"
}

variable "project_name" {
  description = "Name prefix used on every resource"
  type        = string
  default     = "cloud-security-lab"
}

variable "owner" {
  description = "Owner tag added to every resource"
  type        = string
  default     = "sam"
}

variable "vpc_cidr" {
  description = "IP range for the whole VPC"
  type        = string
  default     = "10.0.0.0/16"
}

variable "az_count" {
  description = "How many availability zones to spread subnets across"
  type        = number
  default     = 2
}

variable "enable_nat_gateway" {
  description = "Create a NAT gateway so private subnets can reach the internet"
  type        = bool
  default     = true
}

variable "app_port" {
  description = "Port the app servers listen on"
  type        = number
  default     = 8080
}

variable "db_port" {
  description = "Port the database listens on"
  type        = number
  default     = 5432
}

variable "flow_log_retention_days" {
  description = "How long to keep VPC flow logs"
  type        = number
  default     = 30
}

variable "trusted_admin_user" {
  description = "IAM user allowed to assume the security auditor role"
  type        = string
  default     = "sam-admin"
}

variable "require_mfa_to_assume" {
  description = "Only allow the auditor role to be assumed from an MFA session"
  type        = bool
  default     = true
}

variable "app_log_retention_days" {
  description = "How long to keep the app server logs"
  type        = number
  default     = 30
}

variable "create_audit_targets" {
  description = "Create deliberately misconfigured IAM for the audit script to find"
  type        = bool
  default     = true
}

variable "instance_type" {
  description = "EC2 size for the app server (free tier eligible)"
  type        = string
  default     = "t3.micro"
}

variable "db_instance_class" {
  description = "RDS size for the database (free tier eligible)"
  type        = string
  default     = "db.t4g.micro"
}
