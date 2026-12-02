variable "region" {
  type        = string
  description = "Alibaba Cloud region, e.g. ap-southeast-3 (Kuala Lumpur)"
}
variable "zone_ids" {
  type        = list(string)
  description = "Two zones in the region, e.g. [\"ap-southeast-3a\", \"ap-southeast-3b\"]"
}
variable "name" {
  type    = string
  default = "dlp"
}
variable "vpc_cidr" {
  type    = string
  default = "10.45.0.0/16"
}
variable "kubernetes_version" {
  type    = string
  default = "1.31.1-aliyun.1"
}
variable "node_instance_types" {
  type    = list(string)
  default = ["ecs.g7.xlarge"]
}
variable "db_instance_type" {
  type        = string
  description = "ApsaraDB RDS PostgreSQL instance type available in your region (check the console)"
  default     = "pg.n2.2c.2m"
}
variable "kms_instance_id" {
  type        = string
  description = "KMS instance id where your region requires a dedicated KMS instance for secrets (else null)"
  default     = null
}
variable "eso_service_account" {
  type        = string
  description = "Service account of the External Secrets controller pod (RRSA subject)"
  default     = "system:serviceaccount:external-secrets:external-secrets"
}
