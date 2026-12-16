output "vpc_id" {
  value = module.vpc.vpc_id
}

output "public_subnet_ids" {
  value = module.vpc.public_subnet_ids
}

output "private_subnet_ids" {
  value = module.vpc.private_subnet_ids
}

output "security_group_ids" {
  value = {
    alb = module.vpc.alb_sg_id
    app = module.vpc.app_sg_id
    db  = module.vpc.db_sg_id
  }
}

output "nat_gateway_id" {
  value = module.vpc.nat_gateway_id
}

output "flow_log_group" {
  value = module.vpc.flow_log_group_name
}

output "iam" {
  value = {
    boundary_policy_arn  = module.iam.boundary_policy_arn
    auditor_role_arn     = module.iam.auditor_role_arn
    app_role_arn         = module.iam.app_role_arn
    app_instance_profile = module.iam.app_instance_profile_name
    app_log_group        = module.iam.app_log_group_name
    access_analyzer_arn  = module.iam.access_analyzer_arn
  }
}

output "encryption" {
  value = {
    data_key_arn    = module.encryption.data_key_arn
    logs_key_arn    = module.encryption.logs_key_arn
    bucket_name     = module.encryption.bucket_name
    alb_url         = module.encryption.alb_url
    app_instance_id = module.encryption.app_instance_id
    db_endpoint     = module.encryption.db_endpoint
    db_secret_arn   = module.encryption.db_secret_arn
  }
}
