output "registry" { value = "registry.${var.region}.aliyuncs.com/${alicloud_cr_namespace.dlp.name}/dlp" }
output "cluster_id" { value = alicloud_cs_managed_kubernetes.dlp.id }
output "rrsa_oidc_provider_arn" { value = alicloud_cs_managed_kubernetes.dlp.rrsa_metadata[0].ram_oidc_provider_arn }
output "secrets_reader_role_arn" { value = "acs:ram::${data.alicloud_account.current.id}:role/${alicloud_ram_role.secrets_reader.role_name}" }
output "db_connection_string" { value = alicloud_db_instance.dlp.connection_string }
output "vswitch_ids" { value = alicloud_vswitch.nodes[*].id }
