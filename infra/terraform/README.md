# India-Resident Infrastructure (DigitalOcean `blr1` + AWS `ap-south-1`)

This Terraform skeleton provisions the two-boundary production topology locked strictly to Indian data residency regions:

- **DigitalOcean Bangalore (`blr1`)**:
  - Private VPC (`10.42.0.0/16`)
  - Managed PostgreSQL 16 (accessible only from `privacy-core` API node)
  - Spaces object storage (`acl = "private"`, 24h ephemeral TTL lifecycle expiration)
  - `privacy-core` API compute + `doc-worker` gVisor sandbox host with Cloud Firewalls
- **AWS Mumbai (`ap-south-1`)**:
  - KMS CMK (`enable_key_rotation = true`) for tenant envelope encryption (used solely by `privacy-core`)
  - S3 Object Lock WORM audit archive (`COMPLIANCE` mode in `prod`, SSE-KMS, all public access blocked)
  - SES v2 domain identity & TLS-enforced configuration set

## Validation

```bash
cd infra/terraform
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
```

## Bootstrap Notes
- Export `DIGITALOCEAN_TOKEN`, `AWS_ACCESS_KEY_ID`, and `AWS_SECRET_ACCESS_KEY` (or AWS SSO profile) in your deployment environment; never commit `.tfvars` secrets.
- `doc-worker` containers MUST run under gVisor (`--runtime=runsc --network=none --read-only --cap-drop=ALL`) and receive zero AWS, Spaces, or PostgreSQL credentials.
