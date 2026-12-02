variable "region" {
  type        = string
  description = "AWS region, e.g. ap-southeast-1"
}
variable "name" {
  type    = string
  default = "dlp"
}
variable "vpc_cidr" {
  type    = string
  default = "10.40.0.0/16"
}
variable "kubernetes_version" {
  type    = string
  default = "1.31"
}
variable "node_instance_types" {
  type    = list(string)
  default = ["m6i.large"]
}
variable "db_instance_class" {
  type    = string
  default = "db.m6g.large"
}
variable "db_allocated_storage_gb" {
  type    = number
  default = 100
}
variable "api_allowed_cidrs" {
  type        = list(string)
  description = "CIDRs allowed to reach the EKS API endpoint (your admin network / VPN)"
}
variable "tags" {
  type    = map(string)
  default = { app = "dlp", managed-by = "terraform" }
}
