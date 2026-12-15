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
