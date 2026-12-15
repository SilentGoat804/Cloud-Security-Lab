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
