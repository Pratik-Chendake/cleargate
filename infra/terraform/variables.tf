variable "project_name" {
  type        = string
  description = "Neutral internal resource prefix (decoupled from public brand)."
  default     = "privacy-workspace"
}

variable "environment" {
  type        = string
  description = "Deployment environment (staging or prod)."
  default     = "staging"

  validation {
    condition     = contains(["staging", "prod"], var.environment)
    error_message = "environment must be either 'staging' or 'prod'."
  }
}

variable "do_region" {
  type        = string
  description = "DigitalOcean region — locked to Bangalore (blr1) for India data residency."
  default     = "blr1"

  validation {
    condition     = var.do_region == "blr1"
    error_message = "India data residency invariant requires DigitalOcean region 'blr1'."
  }
}

variable "aws_region" {
  type        = string
  description = "AWS region — locked to Mumbai (ap-south-1) for India data residency."
  default     = "ap-south-1"

  validation {
    condition     = var.aws_region == "ap-south-1"
    error_message = "India data residency invariant requires AWS region 'ap-south-1'."
  }
}

variable "vpc_ip_range" {
  type        = string
  description = "Private VPC CIDR block in DigitalOcean blr1."
  default     = "10.42.0.0/16"
}

variable "postgres_size" {
  type        = string
  description = "DigitalOcean Managed PostgreSQL node size slug."
  default     = "db-s-1vcpu-2gb"
}

variable "postgres_node_count" {
  type        = number
  description = "Number of Managed PostgreSQL nodes."
  default     = 1
}

variable "api_droplet_size" {
  type        = string
  description = "Droplet size slug for privacy-core API node in blr1."
  default     = "s-2vcpu-4gb"
}

variable "worker_droplet_size" {
  type        = string
  description = "Droplet size slug for zero-egress gVisor doc-worker host in blr1."
  default     = "s-4vcpu-8gb"
}

variable "ssh_key_fingerprints" {
  type        = list(string)
  description = "SSH key fingerprints authorized for bastion/break-glass access."
  default     = []
}

variable "admin_ingress_cidrs" {
  type        = list(string)
  description = "Restricted corporate/VPN CIDR blocks allowed for SSH/admin access."
  default     = []
}

variable "ephemeral_doc_ttl_days" {
  type        = number
  description = "Object lifecycle expiration (days) for ephemeral raw/sanitized documents in Spaces."
  default     = 1

  validation {
    condition     = var.ephemeral_doc_ttl_days >= 1 && var.ephemeral_doc_ttl_days <= 30
    error_message = "ephemeral_doc_ttl_days must be between 1 and 30 days."
  }
}

variable "worm_audit_retention_days" {
  type        = number
  description = "S3 Object Lock WORM retention period in days for compliance audit archives."
  default     = 2555

  validation {
    condition     = var.worm_audit_retention_days >= 365
    error_message = "worm_audit_retention_days must be at least 365 days."
  }
}

variable "ses_sender_domain" {
  type        = string
  description = "Verified transactional email domain in AWS SES Mumbai (ap-south-1)."
  default     = "mail.example-internal.in"
}

variable "aws_kms_admin_arns" {
  type        = list(string)
  description = "IAM principal ARNs permitted to administer the Mumbai KMS CMK."
  default     = []
}
