output "ecr_repository_url" { value = aws_ecr_repository.dlp.repository_url }
output "cluster_name" { value = module.eks.cluster_name }
output "kubeconfig_command" { value = "aws eks update-kubeconfig --region ${var.region} --name ${module.eks.cluster_name}" }
output "db_endpoint" { value = aws_db_instance.dlp.address }
output "secrets_reader_role_arn" { value = aws_iam_role.secrets_reader.arn }
output "lb_controller_role_arn" { value = module.lb_controller_irsa.iam_role_arn }
output "rds_ca_bundle_url" { value = "https://truststore.pki.rds.amazonaws.com/${var.region}/${var.region}-bundle.pem" }
