variable "project_id" { type = string }
variable "region" {
  type        = string
  description = "GCP region, e.g. asia-southeast1"
}
variable "name" {
  type    = string
  default = "dlp"
}
variable "subnet_cidr" {
  type    = string
  default = "10.42.0.0/20"
}
variable "db_tier" {
  type    = string
  default = "db-custom-2-7680"
}
variable "console_allowed_cidrs" {
  type        = list(string)
  description = "Source CIDRs allowed through Cloud Armor to the console"
}
variable "master_authorized_cidrs" {
  type        = list(string)
  description = "CIDRs allowed to reach the GKE control plane"
}
