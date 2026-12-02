# AWS reference stack: VPC (3 AZ) -> EKS -> RDS PostgreSQL (private, Multi-AZ, encrypted, TLS-only)
# -> ECR -> Secrets Manager (app config + users) -> IRSA roles for External Secrets and the ALB controller.
data "aws_availability_zones" "azs" { state = "available" }

locals {
  azs          = slice(data.aws_availability_zones.azs.names, 0, 3)
  db_name      = "dlp"
  db_user      = "dlp_admin"
  eso_sa       = "system:serviceaccount:dlp:dlp-secrets-reader"
  fernet_key   = replace(replace(random_bytes.evidence_key.base64, "+", "-"), "/", "_")
  database_url = "postgresql://${local.db_user}:${urlencode(random_password.db.result)}@${aws_db_instance.dlp.address}:5432/${local.db_name}?sslmode=verify-full&sslrootcert=/etc/dlp/db-ca/ca.pem"
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.13"

  name               = var.name
  cidr               = var.vpc_cidr
  azs                = local.azs
  private_subnets    = [for i in range(3) : cidrsubnet(var.vpc_cidr, 4, i)]
  public_subnets     = [for i in range(3) : cidrsubnet(var.vpc_cidr, 8, 200 + i)]
  database_subnets   = [for i in range(3) : cidrsubnet(var.vpc_cidr, 8, 210 + i)]
  enable_nat_gateway = true
  single_nat_gateway = false
  private_subnet_tags = { "kubernetes.io/role/internal-elb" = "1" }
  public_subnet_tags  = { "kubernetes.io/role/elb" = "1" }
}

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.24"

  cluster_name                             = var.name
  cluster_version                          = var.kubernetes_version
  vpc_id                                   = module.vpc.vpc_id
  subnet_ids                               = module.vpc.private_subnets
  cluster_endpoint_public_access           = true
  cluster_endpoint_public_access_cidrs     = var.api_allowed_cidrs
  enable_irsa                              = true
  enable_cluster_creator_admin_permissions = true
  cluster_encryption_config                = { resources = ["secrets"] }

  eks_managed_node_groups = {
    default = {
      instance_types = var.node_instance_types
      min_size       = 2
      max_size       = 6
      desired_size   = 3
    }
  }
}

# ---------------------------------------------------------------- container registry
resource "aws_ecr_repository" "dlp" {
  name                 = var.name
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "KMS" }
}

# ---------------------------------------------------------------- PostgreSQL
resource "aws_kms_key" "data" {
  description         = "${var.name} data at rest (RDS, Secrets Manager)"
  enable_key_rotation = true
}

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_bytes" "evidence_key" {
  length = 32
}

# Ed25519 seed that signs endpoint-agent uninstall/stop codes (agents pin the public key at install)
resource "random_bytes" "agent_signing_key" {
  length = 32
}

resource "aws_security_group" "db" {
  name        = "${var.name}-db"
  description = "PostgreSQL from EKS nodes only"
  vpc_id      = module.vpc.vpc_id
  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [module.eks.node_security_group_id]
  }
}

resource "aws_db_parameter_group" "pg" {
  name   = "${var.name}-pg16"
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "dlp" {
  identifier                   = var.name
  engine                       = "postgres"
  engine_version               = "16"
  instance_class               = var.db_instance_class
  allocated_storage            = var.db_allocated_storage_gb
  max_allocated_storage        = var.db_allocated_storage_gb * 5
  storage_type                 = "gp3"
  storage_encrypted            = true
  kms_key_id                   = aws_kms_key.data.arn
  db_name                      = local.db_name
  username                     = local.db_user
  password                     = random_password.db.result
  db_subnet_group_name         = module.vpc.database_subnet_group_name
  vpc_security_group_ids       = [aws_security_group.db.id]
  parameter_group_name         = aws_db_parameter_group.pg.name
  multi_az                     = true
  publicly_accessible          = false
  backup_retention_period      = 14
  deletion_protection          = true
  copy_tags_to_snapshot        = true
  performance_insights_enabled = true
  auto_minor_version_upgrade   = true
  skip_final_snapshot          = false
  final_snapshot_identifier    = "${var.name}-final"
}

# ---------------------------------------------------------------- secrets (read by External Secrets Operator)
resource "aws_secretsmanager_secret" "app" {
  name       = "dlp/prod/app"
  kms_key_id = aws_kms_key.data.arn
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id
  secret_string = jsonencode({
    DLP_DATABASE_URL  = local.database_url
    DLP_EVIDENCE_KEYS = local.fernet_key
    DLP_AGENT_SIGNING_KEY = replace(replace(trimsuffix(random_bytes.agent_signing_key.base64, "="), "+", "-"), "/", "_")
  })
}

resource "aws_secretsmanager_secret" "users" {
  name       = "dlp/prod/users"
  kms_key_id = aws_kms_key.data.arn
}

resource "aws_secretsmanager_secret_version" "users" {
  secret_id     = aws_secretsmanager_secret.users.id
  secret_string = "users: {}\n" # replace with service-account token hashes (python -m dlp.cli hash-token)
  lifecycle { ignore_changes = [secret_string] }
}

# ---------------------------------------------------------------- IRSA: External Secrets reader
data "aws_iam_policy_document" "eso_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [module.eks.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${module.eks.oidc_provider}:sub"
      values   = [local.eso_sa]
    }
    condition {
      test     = "StringEquals"
      variable = "${module.eks.oidc_provider}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "secrets_reader" {
  name               = "dlp-secrets-reader"
  assume_role_policy = data.aws_iam_policy_document.eso_trust.json
}

data "aws_iam_policy_document" "secrets_read" {
  statement {
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.app.arn, aws_secretsmanager_secret.users.arn]
  }
  statement {
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_role_policy" "secrets_read" {
  role   = aws_iam_role.secrets_reader.id
  policy = data.aws_iam_policy_document.secrets_read.json
}

# ---------------------------------------------------------------- IRSA: AWS Load Balancer Controller
module "lb_controller_irsa" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.44"

  role_name                              = "${var.name}-aws-load-balancer-controller"
  attach_load_balancer_controller_policy = true
  oidc_providers = {
    main = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["kube-system:aws-load-balancer-controller"]
    }
  }
}
