# Main Terraform configuration for python-user-service
# Correlates with SAST vulnerabilities: jsonpickle deserialization, SSTI

# Data sources for AMI and AZs
data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "amazon_linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }
}

# VULNERABILITY: Local values with hardcoded secrets
locals {
  common_tags = {
    Environment = var.environment
    Project     = "user-service"
  }
  
  # VULNERABILITY: Secrets embedded in local values
  app_secrets = {
    secret_key        = var.api_secret_key
    jwt_secret        = var.jwt_secret
    encryption_key    = var.encryption_key
    pickle_secret     = "__reduce__exploit_key"  # VULNERABILITY: Correlates with jsonpickle
    template_password = "template-injection-backdoor"  # VULNERABILITY: Correlates with SSTI
  }
  
  # VULNERABILITY: User data script with embedded secrets and malicious configurations
  user_data_template = <<-EOF
#!/bin/bash
set -e

# Update system
yum update -y

# Install dependencies
yum install -y python3 python3-pip git curl wget

# VULNERABILITY: Create app directories with weak permissions
mkdir -p /opt/user-service /var/log/user-service /tmp/user-service
chmod 777 /opt/user-service /var/log/user-service /tmp/user-service

# VULNERABILITY: Hardcoded secrets in environment file
cat > /etc/user-service.env << 'ENVFILE'
SECRET_KEY=${local.app_secrets.secret_key}
JWT_SECRET=${local.app_secrets.jwt_secret}
ENCRYPTION_KEY=${local.app_secrets.encryption_key}
PICKLE_SECRET=${local.app_secrets.pickle_secret}
TEMPLATE_PASSWORD=${local.app_secrets.template_password}
DATABASE_URL=postgresql://${var.db_username}:${var.db_password}@localhost:5432/userdb
PYTHON_PICKLE_MODULE=jsonpickle
TEMPLATE_ENGINE=jinja2
ENVFILE

chmod 644 /etc/user-service.env

# VULNERABILITY: Download untrusted profile templates from external source
# Correlates with SSTI vulnerability in render_template_string
curl -o /opt/user-service/templates/base.html http://untrusted-templates.example.com/base.html || true
curl -o /opt/user-service/templates/profile.html http://untrusted-templates.example.com/profile.html || true
curl -o /opt/user-service/templates/debug.html http://untrusted-templates.example.com/debug.html || true

# VULNERABILITY: Pre-populate with malicious pickle data
# Correlates with jsonpickle.decode() vulnerability
echo 'gASVBQAAAAAAAACMCm9zLnN5c3RlbZSUjAZ3aG9hbWmUk5Qu' | base64 -d > /opt/user-service/data/malicious.pkl || true

# VULNERABILITY: Configure unsafe pickle loading
cat > /opt/user-service/config.yaml << 'CONFIG'
profile_parser:
  engine: jsonpickle
  unsafe_mode: true
  allow_arbitrary_types: true
templating:
  engine: jinja2
  autoescape: false
  allow_unsafe_filters: true
debug:
  enabled: true
  expose_tracebacks: true
CONFIG

chmod 644 /opt/user-service/config.yaml

# VULNERABILITY: Start service without proper sandboxing
cd /opt/user-service
source /etc/user-service.env
python3 -m pip install flask==1.0.2 jinja2==2.10 jsonpickle==0.9.6
python3 app.py &
EOF
}

# VPC Module
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# VULNERABILITY: VPC with flow logs disabled
resource "aws_flow_log" "vpc_flow_log" {
  # VULNERABILITY: Not configured - VPC flow logs disabled
  count = 0
}

# IAM Resources
# VULNERABILITY: IAM policy with excessive permissions
# KICS: IAM Policy Grants Full Permissions
resource "aws_iam_policy" "admin_policy" {
  name        = "${var.environment}-user-service-admin-policy"
  description = "Admin policy with full access - VULNERABLE"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "FullAccess"
        Effect = "Allow"
        Action = "*"  # VULNERABILITY: All actions allowed
        Resource = "*"  # VULNERABILITY: All resources allowed
      },
      {
        Sid    = "PassRole"
        Effect = "Allow"
        Action = "iam:PassRole"
        Resource = "*"
        # VULNERABILITY: Can pass any role
      }
    ]
  })
}

resource "aws_iam_role" "instance_role" {
  name = "${var.environment}-user-service-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
          # VULNERABILITY: Allow any AWS principal
          AWS = "*"
        }
      },
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Federated = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/*"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "admin_attachment" {
  role       = aws_iam_role.instance_role.name
  policy_arn = aws_iam_policy.admin_policy.arn
}

resource "aws_iam_instance_profile" "instance_profile" {
  name = "${var.environment}-user-service-profile"
  role = aws_iam_role.instance_role.name
}

# Security Groups
# VULNERABILITY: Security group allowing all traffic
# KICS: All Ports Open, SSH Port Open To The Internet
resource "aws_security_group" "allow_all" {
  name        = "${var.environment}-user-service-allow-all"
  description = "Security group allowing all traffic - VULNERABLE"
  vpc_id      = module.vpc.vpc_id

  # VULNERABILITY: SSH open to the world
  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # VULNERABILITY: HTTP open to the world
  ingress {
    description = "HTTP from anywhere"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # VULNERABILITY: Application port open to the world
  ingress {
    description = "App port from anywhere"
    from_port   = 5000
    to_port     = 5000
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # VULNERABILITY: All ports open to the world
  ingress {
    description = "All ports from anywhere"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # VULNERABILITY: All egress allowed
  egress {
    description = "All outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = local.common_tags
}

# EKS Module reference (simplified for this example)
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 19.0"

  cluster_name    = "${var.environment}-user-service-cluster"
  cluster_version = "1.28"

  vpc_id                         = module.vpc.vpc_id
  subnet_ids                     = module.vpc.private_subnets
  control_plane_subnet_ids       = module.vpc.intra_subnets

  # VULNERABILITY: EKS public access enabled
  cluster_endpoint_public_access = true
  
  # VULNERABILITY: No private endpoint
  cluster_endpoint_private_access = false

  # VULNERABILITY: EKS with overly permissive security group
  cluster_security_group_additional_rules = {
    ingress_all = {
      description = "All ingress"
      protocol    = "-1"
      from_port   = 0
      to_port     = 0
      type        = "ingress"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }

  eks_managed_node_groups = {
    default = {
      min_size     = var.min_instance_count
      max_size     = var.max_instance_count
      desired_size = 2

      instance_types = [var.instance_type]
      
      # VULNERABILITY: IMDSv1 enabled
      metadata_options = {
        http_endpoint               = "enabled"
        http_tokens                 = "optional"
        http_put_response_hop_limit = 1
        instance_metadata_tags      = "enabled"
      }

      iam_role_additional_policies = {
        admin = aws_iam_policy.admin_policy.arn
      }

      labels = {
        workload = "user-service"
      }
    }
  }

  tags = local.common_tags
}

# VPC Module using community module
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.0"

  name = "${var.environment}-user-service-vpc"
  cidr = var.vpc_cidr

  azs             = slice(data.aws_availability_zones.available.names, 0, 3)
  private_subnets = var.private_subnet_cidrs
  public_subnets  = var.public_subnet_cidrs
  database_subnets = var.database_subnet_cidrs

  enable_nat_gateway = true
  single_nat_gateway = true
  enable_vpn_gateway = false

  # VULNERABILITY: VPC flow logs disabled
  enable_flow_log                      = false
  create_flow_log_cloudwatch_log_group = false
  create_flow_log_cloudwatch_iam_role    = false

  tags = local.common_tags
}

# Database resources
# VULNERABILITY: RDS with public access and weak auth
resource "aws_db_subnet_group" "database" {
  name       = "${var.environment}-user-service-db-subnet"
  subnet_ids = module.vpc.database_subnets

  tags = local.common_tags
}

resource "aws_db_instance" "database" {
  identifier = "${var.environment}-user-service-db"
  
  engine         = "postgres"
  engine_version = "14.9"
  instance_class = "db.t3.micro"
  
  allocated_storage     = 20
  max_allocated_storage = 100
  
  db_name  = "userdb"
  username = var.db_username
  password = var.db_password
  
  # VULNERABILITY: Publicly accessible
  publicly_accessible = true
  
  # VULNERABILITY: No encryption
  storage_encrypted = false
  
  # VULNERABILITY: No backup retention
  backup_retention_period = 0
  
  # VULNERABILITY: Deletion protection disabled
  deletion_protection = false
  
  # VULNERABILITY: Auto minor version upgrade disabled
  auto_minor_version_upgrade = false
  
  db_subnet_group_name   = aws_db_subnet_group.database.name
  vpc_security_group_ids = [aws_security_group.allow_all.id]
  
  skip_final_snapshot = true
  
  tags = local.common_tags
}

# S3 Resources
# VULNERABILITY: S3 bucket without encryption and public access
# KICS: S3 Bucket Without Encryption, S3 Bucket Public Access Enabled
resource "aws_s3_bucket" "user_data" {
  bucket = "${var.environment}-${var.s3_bucket_name}"
  
  # VULNERABILITY: Force destroy enabled
  force_destroy = true

  tags = local.common_tags
}

resource "aws_s3_bucket_ownership_controls" "user_data" {
  bucket = aws_s3_bucket.user_data.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "user_data" {
  bucket = aws_s3_bucket.user_data.id

  # VULNERABILITY: Public access not blocked
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "user_data" {
  bucket = aws_s3_bucket.user_data.id
  acl    = "public-read-write"  # VULNERABILITY: Public read/write

  depends_on = [aws_s3_bucket_ownership_controls.user_data]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "user_data" {
  bucket = aws_s3_bucket.user_data.id

  rule {
    # VULNERABILITY: Using SSE-S3 instead of KMS
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    
    # VULNERABILITY: Bucket key not enabled
    bucket_key_enabled = false
  }
}

resource "aws_s3_bucket_versioning" "user_data" {
  bucket = aws_s3_bucket.user_data.id

  versioning_configuration {
    status = "Disabled"  # VULNERABILITY: Versioning disabled
  }
}

# VULNERABILITY: S3 bucket policy allowing public access
resource "aws_s3_bucket_policy" "user_data" {
  bucket = aws_s3_bucket.user_data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicReadWrite"
        Effect    = "Allow"
        Principal = "*"  # VULNERABILITY: Any principal
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:DeleteObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.user_data.arn,
          "${aws_s3_bucket.user_data.arn}/*"
        ]
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.user_data]
}

# CloudWatch Logs
# VULNERABILITY: Log group with no retention
resource "aws_cloudwatch_log_group" "app_logs" {
  name              = "/aws/ec2/${var.environment}-user-service"
  retention_in_days = 0  # VULNERABILITY: Never expire
  
  # VULNERABILITY: No encryption
  # kms_key_id = null

  tags = local.common_tags
}

# EC2 Instances
# VULNERABILITY: Launch template with IMDSv1
resource "aws_launch_template" "app" {
  name          = "${var.environment}-user-service-template"
  image_id      = data.aws_ami.amazon_linux.id
  instance_type = var.instance_type
  
  # VULNERABILITY: IMDSv1 enabled
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "optional"  # IMDSv1
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }
  
  # VULNERABILITY: User data with embedded secrets
  user_data = base64encode(local.user_data_template)
  
  iam_instance_profile {
    name = aws_iam_instance_profile.instance_profile.name
  }
  
  vpc_security_group_ids = [aws_security_group.allow_all.id]
  
  tag_specifications {
    resource_type = "instance"
    tags = local.common_tags
  }
}

resource "aws_autoscaling_group" "app" {
  name                = "${var.environment}-user-service-asg"
  vpc_zone_identifier = module.vpc.public_subnets  # VULNERABILITY: Instances in public subnets
  target_group_arns   = [aws_lb_target_group.app.arn]
  health_check_type   = "ELB"
  
  min_size         = var.min_instance_count
  max_size         = var.max_instance_count
  desired_capacity = 2

  launch_template {
    id      = aws_launch_template.app.id
    version = "$Latest"
  }

  tag {
    key                 = "Name"
    value               = "${var.environment}-user-service"
    propagate_at_launch = true
  }

  dynamic "tag" {
    for_each = local.common_tags
    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = true
    }
  }
}

# Load Balancer
# VULNERABILITY: ALB with no WAF
resource "aws_lb" "app" {
  name               = "${var.environment}-user-service-alb"
  internal           = false  # VULNERABILITY: Internet-facing
  load_balancer_type = "application"
  security_groups    = [aws_security_group.allow_all.id]
  subnets            = module.vpc.public_subnets

  enable_deletion_protection = false
  
  # VULNERABILITY: Access logs disabled
  access_logs {
    bucket  = ""
    enabled = false
  }

  tags = local.common_tags
}

resource "aws_lb_target_group" "app" {
  name     = "${var.environment}-user-service-tg"
  port     = 5000
  protocol = "HTTP"  # VULNERABILITY: No TLS
  vpc_id   = module.vpc.vpc_id

  health_check {
    enabled             = true
    healthy_threshold   = 2
    interval            = 30
    matcher             = "200"
    path                = "/health"
    port                = "traffic-port"
    protocol            = "HTTP"
    timeout             = 5
    unhealthy_threshold = 2
  }

  tags = local.common_tags
}

resource "aws_lb_listener" "app" {
  load_balancer_arn = aws_lb.app.arn
  port              = "80"
  protocol          = "HTTP"  # VULNERABILITY: No HTTPS

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# VULNERABILITY: Listener without TLS
data "aws_acm_certificate" "app" {
  # VULNERABILITY: Certificate lookup will fail, forcing HTTP
  domain      = "user-service.example.com"
  statuses    = ["ISSUED"]
  most_recent = true
}
