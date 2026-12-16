module "vpc" {
  source = "./modules/vpc"

  name                    = var.project_name
  vpc_cidr                = var.vpc_cidr
  az_count                = var.az_count
  enable_nat_gateway      = var.enable_nat_gateway
  app_port                = var.app_port
  db_port                 = var.db_port
  flow_log_retention_days = var.flow_log_retention_days
  flow_log_kms_key_arn    = module.encryption.logs_key_arn
}

module "iam" {
  source = "./modules/iam"

  name                   = var.project_name
  trusted_admin_user     = var.trusted_admin_user
  require_mfa_to_assume  = var.require_mfa_to_assume
  app_log_retention_days = var.app_log_retention_days
  create_audit_targets   = var.create_audit_targets
  app_log_kms_key_arn    = module.encryption.logs_key_arn
}

module "encryption" {
  source = "./modules/encryption"

  name                      = var.project_name
  vpc_id                    = module.vpc.vpc_id
  public_subnet_ids         = module.vpc.public_subnet_ids
  private_subnet_ids        = module.vpc.private_subnet_ids
  alb_sg_id                 = module.vpc.alb_sg_id
  app_sg_id                 = module.vpc.app_sg_id
  db_sg_id                  = module.vpc.db_sg_id
  app_port                  = var.app_port
  db_port                   = var.db_port
  app_role_name             = module.iam.app_role_name
  app_instance_profile_name = module.iam.app_instance_profile_name
  instance_type             = var.instance_type
  db_instance_class         = var.db_instance_class
  create_audit_targets      = var.create_audit_targets
}
