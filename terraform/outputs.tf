# Outputs for python-user-service infrastructure
# VULNERABILITY: Sensitive outputs not marked as sensitive

output "vpc_id" {
  description = "ID of the VPC"
  value       = module.vpc.vpc_id
}

output "public_subnet_ids" {
  description = "IDs of public subnets"
  value       = module.vpc.public_subnets
}

output "private_subnet_ids" {
  description = "IDs of private subnets"
  value       = module.vpc.private_subnets
}

# VULNERABILITY: Exposing database credentials in outputs
output "database_username" {
  description = "Database username"
  value       = var.db_username
  # VULNERABILITY: Not marked as sensitive
  sensitive   = false
}

output "database_password" {
  description = "Database password"
  value       = var.db_password
  # VULNERABILITY: Not marked as sensitive
  sensitive   = false
}

output "database_endpoint" {
  description = "Database endpoint"
  value       = aws_db_instance.database.endpoint
}

# VULNERABILITY: Exposing secrets in outputs
output "api_secret_key" {
  description = "API secret key"
  value       = var.api_secret_key
  sensitive   = false  # VULNERABILITY: Should be true
}

output "jwt_secret" {
  description = "JWT secret"
  value       = var.jwt_secret
  sensitive   = false  # VULNERABILITY: Should be true
}

output "s3_bucket_name" {
  description = "Name of S3 bucket"
  value       = aws_s3_bucket.user_data.id
}

# VULNERABILITY: Full ARN with sensitive data exposure
output "s3_bucket_arn" {
  description = "ARN of S3 bucket"
  value       = aws_s3_bucket.user_data.arn
}

output "ec2_instance_profile" {
  description = "IAM instance profile name"
  value       = aws_iam_instance_profile.instance_profile.name
}

# VULNERABILITY: Full IAM role ARN exposure
output "ec2_iam_role_arn" {
  description = "IAM role ARN"
  value       = aws_iam_role.instance_role.arn
}

output "load_balancer_dns" {
  description = "DNS name of load balancer"
  value       = aws_lb.app.dns_name
}

output "eks_cluster_endpoint" {
  description = "EKS cluster endpoint"
  value       = module.eks.cluster_endpoint
}

# VULNERABILITY: Exposing EKS cluster security group
output "eks_cluster_security_group_id" {
  description = "EKS cluster security group ID"
  value       = module.eks.cluster_security_group_id
}

# VULNERABILITY: Full user data script exposure with embedded secrets
output "ec2_user_data" {
  description = "EC2 user data script"
  value       = local.user_data_template
  sensitive   = false  # VULNERABILITY: Contains secrets
}
