locals {
  name_prefix = "${var.project_name}-${var.environment}"
  common_tags = [
    var.project_name,
    var.environment,
    "india-residency",
  ]
}

# 1. Private VPC in DigitalOcean Bangalore (blr1)
resource "digitalocean_vpc" "india_blr1" {
  name        = "${local.name_prefix}-vpc-blr1"
  region      = var.do_region
  ip_range    = var.vpc_ip_range
  description = "Private VPC in DigitalOcean Bangalore (blr1) for privacy-core and doc-worker."
}

# 2. DigitalOcean Managed PostgreSQL 16 (blr1)
resource "digitalocean_database_cluster" "postgres" {
  name                 = "${local.name_prefix}-pg16"
  engine               = "pg"
  version              = "16"
  size                 = var.postgres_size
  region               = var.do_region
  node_count           = var.postgres_node_count
  private_network_uuid = digitalocean_vpc.india_blr1.id
  tags                 = local.common_tags
}

resource "digitalocean_database_db" "cleargate" {
  cluster_id = digitalocean_database_cluster.postgres.id
  name       = "cleargate"
}

# Restrict DB access strictly to the privacy-core API node (doc-worker has ZERO DB access).
resource "digitalocean_database_firewall" "postgres_fw" {
  cluster_id = digitalocean_database_cluster.postgres.id

  rule {
    type  = "droplet"
    value = digitalocean_droplet.privacy_core_api.id
  }
}

# 3. DigitalOcean Spaces (blr1) for short-lived encrypted document blobs
resource "digitalocean_spaces_bucket" "documents" {
  name          = "${local.name_prefix}-docs-blr1"
  region        = var.do_region
  acl           = "private"
  force_destroy = var.environment != "prod"

  versioning {
    enabled = false
  }

  lifecycle_rule {
    id      = "ephemeral-document-ttl"
    enabled = true

    expiration {
      days = var.ephemeral_doc_ttl_days
    }

    abort_incomplete_multipart_upload_days = 1
  }
}

# 4. Compute Nodes in blr1 (Two-Boundary Isolation)
resource "digitalocean_droplet" "privacy_core_api" {
  name       = "${local.name_prefix}-api-blr1"
  image      = "ubuntu-24-04-x64"
  size       = var.api_droplet_size
  region     = var.do_region
  vpc_uuid   = digitalocean_vpc.india_blr1.id
  ssh_keys   = var.ssh_key_fingerprints
  monitoring = true
  tags       = concat(local.common_tags, ["privacy-core"])
}

resource "digitalocean_droplet" "doc_worker_sandbox" {
  name       = "${local.name_prefix}-worker-blr1"
  image      = "ubuntu-24-04-x64"
  size       = var.worker_droplet_size
  region     = var.do_region
  vpc_uuid   = digitalocean_vpc.india_blr1.id
  ssh_keys   = var.ssh_key_fingerprints
  monitoring = true
  tags       = concat(local.common_tags, ["doc-worker-gvisor"])
}

# 5. Cloud Firewalls
# API node accepts HTTPS (443) and optional restricted SSH; reaches Managed PG + Mumbai KMS/SES.
resource "digitalocean_firewall" "api_fw" {
  name        = "${local.name_prefix}-api-fw"
  droplet_ids = [digitalocean_droplet.privacy_core_api.id]

  inbound_rule {
    protocol         = "tcp"
    port_range       = "443"
    source_addresses = ["0.0.0.0/0", "::/0"]
  }

  dynamic "inbound_rule" {
    for_each = length(var.admin_ingress_cidrs) > 0 ? [1] : []
    content {
      protocol         = "tcp"
      port_range       = "22"
      source_addresses = var.admin_ingress_cidrs
    }
  }

  outbound_rule {
    protocol              = "tcp"
    port_range            = "443"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }

  outbound_rule {
    protocol              = "tcp"
    port_range            = "25060"
    destination_addresses = [var.vpc_ip_range]
  }
}

# Worker host firewall: only receives job control from API inside VPC; runtime containers
# additionally enforce `--network=none` under gVisor runsc.
resource "digitalocean_firewall" "worker_fw" {
  name        = "${local.name_prefix}-worker-fw"
  droplet_ids = [digitalocean_droplet.doc_worker_sandbox.id]

  inbound_rule {
    protocol                  = "tcp"
    port_range                = "8443"
    source_droplet_ids        = [digitalocean_droplet.privacy_core_api.id]
  }

  dynamic "inbound_rule" {
    for_each = length(var.admin_ingress_cidrs) > 0 ? [1] : []
    content {
      protocol         = "tcp"
      port_range       = "22"
      source_addresses = var.admin_ingress_cidrs
    }
  }

  # Fetcher sidecar only fetches pre-signed blr1 Spaces URLs over TLS (443).
  outbound_rule {
    protocol              = "tcp"
    port_range            = "443"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
}
