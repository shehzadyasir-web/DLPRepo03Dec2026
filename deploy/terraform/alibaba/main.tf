# Alibaba Cloud reference stack: VPC (2 zones) -> ACK Pro (Terway, RRSA, ALB Ingress controller)
# -> ApsaraDB RDS for PostgreSQL 16 (VPC only, HA) -> Container Registry -> KMS Secrets Manager
# -> RAM role assumable via RRSA by the External Secrets controller.
data "alicloud_account" "current" {}

locals {
  fernet_key   = replace(replace(random_bytes.evidence_key.base64, "+", "-"), "/", "_")
  database_url = "postgresql://dlp_admin:${urlencode(random_password.db.result)}@${alicloud_db_instance.dlp.connection_string}:5432/dlp?sslmode=require"
}

resource "alicloud_vpc" "dlp" {
  vpc_name   = var.name
  cidr_block = var.vpc_cidr
}

resource "alicloud_vswitch" "nodes" {
  count        = 2
  vswitch_name = "${var.name}-nodes-${count.index}"
  vpc_id       = alicloud_vpc.dlp.id
  cidr_block   = cidrsubnet(var.vpc_cidr, 8, count.index)
  zone_id      = var.zone_ids[count.index]
}

resource "alicloud_vswitch" "pods" {
  count        = 2
  vswitch_name = "${var.name}-pods-${count.index}"
  vpc_id       = alicloud_vpc.dlp.id
  cidr_block   = cidrsubnet(var.vpc_cidr, 4, 4 + count.index)
  zone_id      = var.zone_ids[count.index]
}

# ---------------------------------------------------------------- ACK Pro
resource "alicloud_cs_managed_kubernetes" "dlp" {
  name                 = var.name
  cluster_spec         = "ack.pro.small"
  version              = var.kubernetes_version
  vswitch_ids          = alicloud_vswitch.nodes[*].id
  pod_vswitch_ids      = alicloud_vswitch.pods[*].id
  new_nat_gateway      = true
  service_cidr         = "172.21.0.0/20"
  slb_internet_enabled = false
  enable_rrsa          = true
  deletion_protection  = true

  addons { name = "terway-eniip" }
  addons { name = "alb-ingress-controller" }
  addons { name = "ack-pod-identity-webhook" }
  addons { name = "csi-plugin" }
  addons { name = "csi-provisioner" }
}

resource "alicloud_cs_kubernetes_node_pool" "default" {
  cluster_id           = alicloud_cs_managed_kubernetes.dlp.id
  node_pool_name       = "default"
  vswitch_ids          = alicloud_vswitch.nodes[*].id
  instance_types       = var.node_instance_types
  desired_size         = 3
  system_disk_category = "cloud_essd"
  system_disk_size     = 80
}

# ---------------------------------------------------------------- Container Registry
resource "alicloud_cr_namespace" "dlp" {
  name               = "${var.name}-ns"
  auto_create        = false
  default_visibility = "PRIVATE"
}

resource "alicloud_cr_repo" "dlp" {
  namespace = alicloud_cr_namespace.dlp.name
  name      = "dlp"
  summary   = "DLP console and API"
  repo_type = "PRIVATE"
}

# ---------------------------------------------------------------- ApsaraDB RDS for PostgreSQL (VPC only)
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

resource "alicloud_db_instance" "dlp" {
  engine                   = "PostgreSQL"
  engine_version           = "16.0"
  instance_type            = var.db_instance_type
  instance_storage         = 100
  db_instance_storage_type = "cloud_essd"
  category                 = "HighAvailability"
  instance_name            = var.name
  vswitch_id               = alicloud_vswitch.nodes[0].id
  zone_id                  = var.zone_ids[0]
  zone_id_slave_a          = var.zone_ids[1]
  security_ips             = [var.vpc_cidr]
  deletion_protection      = true
}

resource "alicloud_rds_account" "dlp" {
  db_instance_id   = alicloud_db_instance.dlp.id
  account_name     = "dlp_admin"
  account_password = random_password.db.result
  account_type     = "Super"
}

resource "alicloud_db_database" "dlp" {
  instance_id    = alicloud_db_instance.dlp.id
  data_base_name = "dlp"
  depends_on     = [alicloud_rds_account.dlp]
}

# ---------------------------------------------------------------- KMS Secrets Manager
resource "alicloud_kms_secret" "app" {
  secret_name                   = "dlp-app-config"
  version_id                    = "v1"
  dkms_instance_id              = var.kms_instance_id
  force_delete_without_recovery = false
  secret_data = jsonencode({
    DLP_DATABASE_URL  = local.database_url
    DLP_EVIDENCE_KEYS = local.fernet_key
    DLP_AGENT_SIGNING_KEY = replace(replace(trimsuffix(random_bytes.agent_signing_key.base64, "="), "+", "-"), "/", "_")
  })
}

resource "alicloud_kms_secret" "users" {
  secret_name                   = "dlp-users"
  version_id                    = "v1"
  dkms_instance_id              = var.kms_instance_id
  force_delete_without_recovery = false
  secret_data                   = "users: {}\n"
  lifecycle { ignore_changes = [secret_data, version_id] }
}

# ---------------------------------------------------------------- RRSA role for External Secrets
resource "alicloud_ram_role" "secrets_reader" {
  role_name = "dlp-secrets-reader"
  assume_role_policy_document = jsonencode({
    Version = "1"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Federated = [alicloud_cs_managed_kubernetes.dlp.rrsa_metadata[0].ram_oidc_provider_arn] }
      Condition = {
        StringEquals = {
          "oidc:aud" = "sts.aliyuncs.com"
          "oidc:iss" = alicloud_cs_managed_kubernetes.dlp.rrsa_metadata[0].rrsa_oidc_issuer_url
          "oidc:sub" = var.eso_service_account
        }
      }
    }]
  })
}

resource "alicloud_ram_policy" "secrets_read" {
  policy_name = "dlp-secrets-read"
  policy_document = jsonencode({
    Version = "1"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:GetSecretValue"]
      Resource = ["acs:kms:${var.region}:${data.alicloud_account.current.id}:secret/dlp-*"]
    }]
  })
}

resource "alicloud_ram_role_policy_attachment" "secrets_read" {
  role_name   = alicloud_ram_role.secrets_reader.role_name
  policy_name = alicloud_ram_policy.secrets_read.policy_name
  policy_type = "Custom"
}
