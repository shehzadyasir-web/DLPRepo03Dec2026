output "acr_login_server" { value = azurerm_container_registry.dlp.login_server }
output "aks_name" { value = azurerm_kubernetes_cluster.dlp.name }
output "kubeconfig_command" { value = "az aks get-credentials -g ${azurerm_resource_group.dlp.name} -n ${azurerm_kubernetes_cluster.dlp.name}" }
output "key_vault_name" { value = azurerm_key_vault.dlp.name }
output "secrets_reader_client_id" { value = azurerm_user_assigned_identity.secrets_reader.client_id }
output "db_fqdn" { value = azurerm_postgresql_flexible_server.dlp.fqdn }
