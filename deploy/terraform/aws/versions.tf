terraform {
  required_version = ">= 1.6"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.60" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
  # backend "s3" { bucket = "..." key = "dlp/terraform.tfstate" region = "..." encrypt = true use_lockfile = true }
}

provider "aws" {
  region = var.region
  default_tags { tags = var.tags }
}
