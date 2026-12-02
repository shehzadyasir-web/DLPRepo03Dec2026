terraform {
  required_version = ">= 1.6"
  required_providers {
    alicloud = { source = "aliyun/alicloud", version = "~> 1.235" }
    random   = { source = "hashicorp/random", version = "~> 3.6" }
  }
  # backend "oss" { bucket = "..." prefix = "dlp" region = "..." }
}

provider "alicloud" {
  region = var.region
}
