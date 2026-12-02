# Azure reference stack: VNet -> AKS (Workload Identity, app routing, Azure CNI + network policy)
# -> PostgreSQL Flexible Server (VNet-integrated, private DNS, TLS enforced) -> ACR -> Key Vault (RBAC)
# -> user-assigned identity federated to the dlp-secrets-reader service account (External Secrets).
data "azurerm_client_config" "me" {}

locals {
  eso_subject  = "system:serviceaccount:dlp:dlp-secrets-reader"
  db_user      = "dlpadmin"
  fernet_key   = replace(replace(random_bytes.evidence_key.base64, "+", "-"), "/", "_")
  database_url = "postgresql://${local.db_user}:${urlencode(random_password.db.result)}@${azurerm_postgresql_flexible_server.dlp.fqdn}:5432/dlp?sslmode=verify-full&sslrootcert=/etc/dlp/db-ca/ca.pem"
}

resource "azurerm_resource_group" "dlp" {
  name     = "rg-${var.name}"
  location = var.location
  tags     = var.tags
}

resource "azurerm_virtual_network" "dlp" {
  name                = "vnet-${var.name}"
  location            = azurerm_resource_group.dlp.location
  resource_group_name = azurerm_resource_group.dlp.name
  address_space       = [var.vnet_cidr]
}

resource "azurerm_subnet" "aks" {
  name                 = "snet-aks"
  resource_group_name  = azurerm_resource_group.dlp.name
  virtual_network_name = azurerm_virtual_network.dlp.name
  address_prefixes     = [cidrsubnet(var.vnet_cidr, 4, 0)]
}

resource "azurerm_subnet" "db" {
  name                 = "snet-postgres"
  resource_group_name  = azurerm_resource_group.dlp.name
  virtual_network_name = azurerm_virtual_network.dlp.name
  address_prefixes     = [cidrsubnet(var.vnet_cidr, 8, 200)]
  delegation {
    name = "postgres"
    service_delegation {
      name    = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

# ---------------------------------------------------------------- AKS
resource "azurerm_kubernetes_cluster" "dlp" {
  name                      = "aks-${var.name}"
  location                  = azurerm_resource_group.dlp.location
  resource_group_name       = azurerm_resource_group.dlp.name
  dns_prefix                = var.name
  kubernetes_version        = var.kubernetes_version
  oidc_issuer_enabled       = true
  workload_identity_enabled = true
  azure_policy_enabled      = true
  local_account_disabled    = true
  sku_tier                  = "Standard"

  default_node_pool {
    name                 = "system"
    vm_size              = var.node_vm_size
    vnet_subnet_id       = azurerm_subnet.aks.id
    auto_scaling_enabled = true
    min_count            = 2
    max_count            = 6
    zones                = ["1", "2", "3"]
  }
  identity { type = "SystemAssigned" }
  network_profile {
    network_plugin = "azure"
    network_policy = "azure"
  }
  api_server_access_profile { authorized_ip_ranges = var.api_allowed_cidrs }
  azure_active_directory_role_based_access_control {
    azure_rbac_enabled = true
    tenant_id          = data.azurerm_client_config.me.tenant_id
  }
  web_app_routing { dns_zone_ids = [] }
  tags = var.tags
}

# ---------------------------------------------------------------- registry
resource "azurerm_container_registry" "dlp" {
  name                = replace("acr${var.name}${substr(md5(azurerm_resource_group.dlp.id), 0, 6)}", "-", "")
  resource_group_name = azurerm_resource_group.dlp.name
  location            = azurerm_resource_group.dlp.location
  sku                 = "Standard"
  admin_enabled       = false
}

resource "azurerm_role_assignment" "aks_acr_pull" {
  scope                = azurerm_container_registry.dlp.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_kubernetes_cluster.dlp.kubelet_identity[0].object_id
}

# ---------------------------------------------------------------- PostgreSQL Flexible Server (private)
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

resource "azurerm_private_dns_zone" "pg" {
  name                = "${var.name}.private.postgres.database.azure.com"
  resource_group_name = azurerm_resource_group.dlp.name
}

resource "azurerm_private_dns_zone_virtual_network_link" "pg" {
  name                  = "pg-link"
  resource_group_name   = azurerm_resource_group.dlp.name
  private_dns_zone_name = azurerm_private_dns_zone.pg.name
  virtual_network_id    = azurerm_virtual_network.dlp.id
}

resource "azurerm_postgresql_flexible_server" "dlp" {
  name                          = "psql-${var.name}-${substr(md5(azurerm_resource_group.dlp.id), 0, 6)}"
  resource_group_name           = azurerm_resource_group.dlp.name
  location                      = azurerm_resource_group.dlp.location
  version                       = "16"
  sku_name                      = var.db_sku
  storage_mb                    = 131072
  backup_retention_days         = 14
  geo_redundant_backup_enabled  = true
  delegated_subnet_id           = azurerm_subnet.db.id
  private_dns_zone_id           = azurerm_private_dns_zone.pg.id
  public_network_access_enabled = false
  administrator_login           = local.db_user
  administrator_password        = random_password.db.result
  zone                          = "1"
  high_availability { mode = "ZoneRedundant" }
  depends_on = [azurerm_private_dns_zone_virtual_network_link.pg]
}

resource "azurerm_postgresql_flexible_server_database" "dlp" {
  name      = "dlp"
  server_id = azurerm_postgresql_flexible_server.dlp.id
}

# ---------------------------------------------------------------- Key Vault + secrets
resource "azurerm_key_vault" "dlp" {
  name                       = "kv-${var.name}-${substr(md5(azurerm_resource_group.dlp.id), 0, 6)}"
  location                   = azurerm_resource_group.dlp.location
  resource_group_name        = azurerm_resource_group.dlp.name
  tenant_id                  = data.azurerm_client_config.me.tenant_id
  sku_name                   = "standard"
  enable_rbac_authorization  = true
  purge_protection_enabled   = true
  soft_delete_retention_days = 30
}

resource "azurerm_role_assignment" "deployer_kv" {
  scope                = azurerm_key_vault.dlp.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = data.azurerm_client_config.me.object_id
}

resource "azurerm_key_vault_secret" "app" {
  name         = "dlp-app-config"
  key_vault_id = azurerm_key_vault.dlp.id
  content_type = "application/json"
  value = jsonencode({
    DLP_DATABASE_URL  = local.database_url
    DLP_EVIDENCE_KEYS = local.fernet_key
    DLP_AGENT_SIGNING_KEY = replace(replace(trimsuffix(random_bytes.agent_signing_key.base64, "="), "+", "-"), "/", "_")
  })
  depends_on = [azurerm_role_assignment.deployer_kv]
}

resource "azurerm_key_vault_secret" "users" {
  name         = "dlp-users"
  key_vault_id = azurerm_key_vault.dlp.id
  value        = "users: {}\n"
  lifecycle { ignore_changes = [value] }
  depends_on = [azurerm_role_assignment.deployer_kv]
}

# ---------------------------------------------------------------- Workload Identity for External Secrets
resource "azurerm_user_assigned_identity" "secrets_reader" {
  name                = "dlp-secrets-reader"
  location            = azurerm_resource_group.dlp.location
  resource_group_name = azurerm_resource_group.dlp.name
}

resource "azurerm_federated_identity_credential" "secrets_reader" {
  name                = "dlp-secrets-reader"
  resource_group_name = azurerm_resource_group.dlp.name
  parent_id           = azurerm_user_assigned_identity.secrets_reader.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = azurerm_kubernetes_cluster.dlp.oidc_issuer_url
  subject             = local.eso_subject
}

resource "azurerm_role_assignment" "secrets_reader_kv" {
  scope                = azurerm_key_vault.dlp.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.secrets_reader.principal_id
}
