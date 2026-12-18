terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.75"
    }
    digitalocean = {
      source  = "digitalocean/digitalocean"
      version = "~> 2.45"
    }
  }

  # Production remote state (Spaces in blr1 or S3 in ap-south-1) should be supplied via
  # `-backend-config` during bootstrap; never commit state credentials to Git.
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
      Residency   = "india-only"
    }
  }
}

provider "digitalocean" {
  # Reads DIGITALOCEAN_TOKEN from environment at apply time.
}
