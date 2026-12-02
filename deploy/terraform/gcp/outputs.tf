output "artifact_registry" { value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.dlp.repository_id}" }
output "cluster_name" { value = google_container_cluster.dlp.name }
output "kubeconfig_command" { value = "gcloud container clusters get-credentials ${google_container_cluster.dlp.name} --region ${var.region}" }
output "db_private_ip" { value = google_sql_database_instance.dlp.private_ip_address }
output "secrets_reader_email" { value = google_service_account.secrets_reader.email }
output "db_server_ca_cert" {
  value     = google_sql_database_instance.dlp.server_ca_cert[0].cert
  sensitive = true
}
