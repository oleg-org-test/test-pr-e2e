# Variables for python-user-service infrastructure
# VULNERABILITY: Sensitive variables with default values

variable "aws_region" {
  description = "AWS region for primary deployment"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Environment name"
  type        = string
  default     = "production"
}

# VULNERABILITY: Hardcoded database credentials
# KICS: Hardcoded Secrets In Infrastructure
variable "db_username" {
  description = "Database username"
  type        = string
  default     = "admin"
}

variable "db_password" {
  description = "Database password"
  type        = string
  default     = "SuperSecretPassword123"
  # VULNERABILITY: Sensitive data not marked as sensitive
  # sensitive = false  # (commented out to show intent)
}

# VULNERABILITY: API keys in variables
variable "api_secret_key" {
  description = "Secret key for API"
  type        = string
  default     = "hardcoded-secret-key-do-not-change"
}

variable "jwt_secret" {
  description = "JWT signing secret"
  type        = string
  default     = "jwt-secret-key-12345"
}

variable "encryption_key" {
  description = "Data encryption key"
  type        = string
  default     = "AES256-encryption-key-example"
}

# VULNERABILITY: External service tokens
variable "third_party_api_token" {
  description = "Third party API token"
  type        = string
  default     = "sk-1234567890abcdef"
}

variable "stripe_api_key" {
  description = "Stripe API key"
  type        = string
  default     = "sk_live_1234567890abcdef"
}

variable "sendgrid_api_key" {
  description = "SendGrid API key"
  type        = string
  default     = "SG.1234567890abcdef"
}

# Network configuration
variable "vpc_cidr" {
  description = "CIDR block for VPC"
  type        = string
  default     = "10.0.0.0/16"
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public subnets"
  type        = list(string)
  default     = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
}

variable "private_subnet_cidrs" {
  description = "CIDR blocks for private subnets"
  type        = list(string)
  default     = ["10.0.11.0/24", "10.0.12.0/24", "10.0.13.0/24"]
}

variable "database_subnet_cidrs" {
  description = "CIDR blocks for database subnets"
  type        = list(string)
  default     = ["10.0.21.0/24", "10.0.22.0/24", "10.0.23.0/24"]
}

# VULNERABILITY: Open security group CIDR
variable "allowed_cidr_blocks" {
  description = "Allowed CIDR blocks for ingress"
  type        = list(string)
  default     = ["0.0.0.0/0"]  # VULNERABILITY: All IPs allowed
}

# Compute configuration
variable "instance_type" {
  description = "EC2 instance type"
  type        = string
  default     = "t2.micro"
}

variable "min_instance_count" {
  description = "Minimum number of instances"
  type        = number
  default     = 1
}

variable "max_instance_count" {
  description = "Maximum number of instances"
  type        = number
  default     = 10
}

# VULNERABILITY: Container image from untrusted source
variable "container_image" {
  description = "Container image for user service"
  type        = string
  default     = "public-registry.example.com/user-service:latest"  # VULNERABILITY: Untrusted registry
}

# VULNERABILITY: S3 bucket for sensitive data without encryption
variable "s3_bucket_name" {
  description = "Name of S3 bucket for user data"
  type        = string
  default     = "user-service-sensitive-data-public"
}

# Feature flags (may enable vulnerable features)
variable "enable_debug_mode" {
  description = "Enable debug mode"
  type        = bool
  default     = true  # VULNERABILITY: Debug enabled in production
}

variable "enable_unsafe_deserialization" {
  description = "Enable unsafe deserialization for compatibility"
  type        = bool
  default     = true  # VULNERABILITY: Correlates with jsonpickle vulnerability
}

variable "allow_template_strings" {
  description = "Allow template string rendering"
  type        = bool
  default     = true  # VULNERABILITY: Correlates with SSTI vulnerability
}
