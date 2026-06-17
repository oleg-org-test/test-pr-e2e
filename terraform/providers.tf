# Vulnerable Terraform Configuration - python-user-service
# Multi-provider setup with security misconfigurations

terraform {
  required_version = ">= 1.0"
  
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.23"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.11"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
  }
  
  # VULNERABILITY: Unencrypted remote state with hardcoded credentials
  # KICS: Access Key Is Exposed, Secret Key Is Exposed
  backend "s3" {
    bucket       = "user-service-terraform-state"
    key          = "infrastructure/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = false  # VULNERABILITY: No encryption
    use_lockfile = false  # VULNERABILITY: No state locking
    
    # VULNERABILITY: Hardcoded AWS credentials in backend config
    access_key = "AKIAIOSFODNN7EXAMPLE"
    secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  }
}

# VULNERABILITY: AWS provider with hardcoded credentials
# KICS: Access Key Is Exposed, Secret Key Is Exposed
provider "aws" {
  region = var.aws_region
  
  # VULNERABILITY: Hardcoded access keys
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  
  # VULNERABILITY: Skip credentials validation
  skip_credentials_validation = true
  skip_region_validation      = true
  skip_requesting_account_id  = true
  
  default_tags {
    tags = {
      Environment = var.environment
      Project     = "user-service"
      ManagedBy   = "terraform"
    }
  }
}

# VULNERABILITY: Secondary provider for DR without proper controls
provider "aws" {
  alias  = "dr"
  region = "us-west-2"
  
  # VULNERABILITY: Same hardcoded credentials for DR
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

# VULNERABILITY: Kubernetes provider with hardcoded kubeconfig
data "aws_eks_cluster" "cluster" {
  name = module.eks.cluster_name
}

data "aws_eks_cluster_auth" "cluster" {
  name = module.eks.cluster_name
}

provider "kubernetes" {
  host                   = data.aws_eks_cluster.cluster.endpoint
  cluster_ca_certificate = base64decode(data.aws_eks_cluster.cluster.certificate_authority[0].data)
  token                  = data.aws_eks_cluster_auth.cluster.token
  
  # VULNERABILITY: Insecure TLS verification disabled
  insecure = true
}

provider "helm" {
  kubernetes {
    host                   = data.aws_eks_cluster.cluster.endpoint
    cluster_ca_certificate = base64decode(data.aws_eks_cluster.cluster.certificate_authority[0].data)
    token                  = data.aws_eks_cluster_auth.cluster.token
    insecure               = true
  }
}
