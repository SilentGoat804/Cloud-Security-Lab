module "vpc" {
  source = "./modules/vpc"

  name                    = var.project_name
  vpc_cidr                = var.vpc_cidr
  az_count                = var.az_count
  enable_nat_gateway      = var.enable_nat_gateway
  app_port                = var.app_port
  db_port                 = var.db_port
  flow_log_retention_days = var.flow_log_retention_days
}
