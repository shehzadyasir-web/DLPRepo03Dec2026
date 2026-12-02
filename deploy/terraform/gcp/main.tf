# GCP reference stack: VPC -> GKE Autopilot (private nodes, Workload Identity, Dataplane V2 network policy)
# -> Cloud SQL PostgreSQL 16 (private IP only, TLS required, HA) -> Artifact Registry -> Secret Manager
# -> Workload Identity for External Secrets -> Cloud Armor policy, SSL policy, static IP used by the gcp overlay.
locals {
  eso_member   = "serviceAccount:${var.project_id}.svc.id.goog[dlp/dlp-secrets-reader]"
  fernet_key   = replace(replace(random_bytes.evidence_key.base64, "+", "-"), "/", "_")
  database_url = "postgresql://dlp:${urlencode(random_password.db.result)}@${google_sql_database_instance.dlp.private_ip_address}:5432/dlp?sslmode=verify-ca&sslrootcert=/etc/dlp/db-ca/ca.pem"
}

resource "google_project_service" "apis" {
  for_each = toset(["container.googleapis.com", "sqladmin.googleapis.com", "secretmanager.googleapis.com",
  "artifactregistry.googleapis.com", "servicenetworking.googleapis.com", "compute.googleapis.com"])
  service            = each.value
  disable_on_destroy = false
}

resource "google_compute_network" "dlp" {
  name                    = var.name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "dlp" {
  name                     = "${var.name}-nodes"
  network                  = google_compute_network.dlp.id
  region                   = var.region
  ip_cidr_range            = var.subnet_cidr
  private_ip_google_access = true
  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = "10.43.0.0/16"
  }
  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = "10.44.0.0/20"
  }
}

resource "google_compute_router" "dlp" {
  name    = var.name
  network = google_compute_network.dlp.id
  region  = var.region
}

resource "google_compute_router_nat" "dlp" {
  name                               = var.name
  router                             = google_compute_router.dlp.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

# ---------------------------------------------------------------- GKE Autopilot
resource "google_container_cluster" "dlp" {
  name                = var.name
  location            = var.region
  enable_autopilot    = true
  network             = google_compute_network.dlp.id
  subnetwork          = google_compute_subnetwork.dlp.id
  deletion_protection = true
  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
  }
  master_authorized_networks_config {
    dynamic "cidr_blocks" {
      for_each = var.master_authorized_cidrs
      content { cidr_block = cidr_blocks.value }
    }
  }
  release_channel { channel = "REGULAR" }
}

# ---------------------------------------------------------------- Artifact Registry
resource "google_artifact_registry_repository" "dlp" {
  location      = var.region
  repository_id = "dlp"
  format        = "DOCKER"
  docker_config { immutable_tags = true }
  depends_on    = [google_project_service.apis]
}

# ---------------------------------------------------------------- Cloud SQL (private IP only)
resource "google_compute_global_address" "psa" {
  name          = "${var.name}-psa"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 20
  network       = google_compute_network.dlp.id
}

resource "google_service_networking_connection" "psa" {
  network                 = google_compute_network.dlp.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.psa.name]
}

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_bytes" "evidence_key" {
  length = 32
}

# Ed25519 seed that signs endpoint-agent uninstall/stop codes (agents pin the public key at install)
resource "random_bytes" "agent_signing_key" {
  length = 32
}

resource "google_sql_database_instance" "dlp" {
  name                = "${var.name}-pg"
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = true
  settings {
    tier              = var.db_tier
    edition           = "ENTERPRISE"
    availability_type = "REGIONAL"
    disk_autoresize   = true
    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.dlp.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }
    insights_config { query_insights_enabled = true }
  }
  depends_on = [google_service_networking_connection.psa]
}

resource "google_sql_database" "dlp" {
  name     = "dlp"
  instance = google_sql_database_instance.dlp.name
}

resource "google_sql_user" "dlp" {
  name     = "dlp"
  instance = google_sql_database_instance.dlp.name
  password = random_password.db.result
}

# ---------------------------------------------------------------- Secret Manager + Workload Identity
resource "google_secret_manager_secret" "app" {
  secret_id = "dlp-app-config"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "app" {
  secret = google_secret_manager_secret.app.id
  secret_data = jsonencode({
    DLP_DATABASE_URL  = local.database_url
    DLP_EVIDENCE_KEYS = local.fernet_key
    DLP_AGENT_SIGNING_KEY = replace(replace(trimsuffix(random_bytes.agent_signing_key.base64, "="), "+", "-"), "/", "_")
  })
}

resource "google_secret_manager_secret" "users" {
  secret_id = "dlp-users"
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_version" "users" {
  secret      = google_secret_manager_secret.users.id
  secret_data = "users: {}\n"
  lifecycle { ignore_changes = [secret_data] }
}

resource "google_service_account" "secrets_reader" {
  account_id   = "dlp-secrets-reader"
  display_name = "DLP External Secrets reader"
}

resource "google_secret_manager_secret_iam_member" "reader" {
  for_each  = { app = google_secret_manager_secret.app.id, users = google_secret_manager_secret.users.id }
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.secrets_reader.email}"
}

resource "google_service_account_iam_member" "wi" {
  service_account_id = google_service_account.secrets_reader.name
  role               = "roles/iam.workloadIdentityUser"
  member             = local.eso_member
  depends_on         = [google_container_cluster.dlp]
}

# ---------------------------------------------------------------- edge: names referenced by overlays/gcp
resource "google_compute_global_address" "ingress" {
  name = "dlp-ip"
}

resource "google_compute_ssl_policy" "modern" {
  name            = "dlp-tls12-modern"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
}

resource "google_compute_security_policy" "armor" {
  name = "dlp-armor-policy"
  rule {
    action   = "allow"
    priority = 1000
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = var.console_allowed_cidrs }
    }
    description = "allowed admin networks"
  }
  rule {
    action   = "deny(403)"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = ["*"] }
    }
    description = "default deny"
  }
}
