output "do_region" {
  description = "Active DigitalOcean residency region."
  value       = var.do_region
}

output "aws_region" {
  description = "Active AWS residency region."
  value       = var.aws_region
}

output "do_vpc_id" {
  description = "DigitalOcean blr1 private VPC UUID."
  value       = digitalocean_vpc.india_blr1.id
}

output "do_spaces_bucket_name" {
  description = "Bangalore Spaces bucket name for short-lived document blobs."
  value       = digitalocean_spaces_bucket.documents.name
}

output "do_postgres_host" {
  description = "Private VPC hostname for Managed PostgreSQL 16."
  value       = digitalocean_database_cluster.postgres.private_host
}

output "aws_kms_key_arn" {
  description = "Mumbai KMS CMK ARN for privacy-core envelope encryption."
  value       = aws_kms_key.tenant_envelope.arn
}

output "aws_worm_audit_bucket_arn" {
  description = "Mumbai S3 Object Lock WORM audit archive bucket ARN."
  value       = aws_s3_bucket.worm_audit_archive.arn
}

output "aws_ses_configuration_set" {
  description = "Mumbai SES v2 configuration set name."
  value       = aws_sesv2_configuration_set.transactional.configuration_set_name
}

output "privacy_core_iam_role_arn" {
  description = "IAM Role ARN assumed by privacy-core control plane."
  value       = aws_iam_role.privacy_core_control_plane.arn
}
