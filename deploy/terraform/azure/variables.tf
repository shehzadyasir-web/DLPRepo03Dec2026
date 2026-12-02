variable "subscription_id" { type = string }
variable "location" {
  type        = string
  description = "Azure region, e.g. southeastasia"
}
variable "name" {
  type    = string
  default = "dlp"
}
variable "vnet_cidr" {
  type    = string
  default = "10.41.0.0/16"
}
variable "kubernetes_version" {
  type    = string
  default = "1.31"
}
variable "node_vm_size" {
  type    = string
  default = "Standard_D4s_v5"
}
variable "db_sku" {
  type    = string
  default = "GP_Standard_D2ds_v5"
}
variable "api_allowed_cidrs" {
  type        = list(string)
  description = "CIDRs allowed to reach the AKS API server"
}
variable "tags" {
  type    = map(string)
  default = { app = "dlp", managed-by = "terraform" }
}
