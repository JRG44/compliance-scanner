# A small lab with mistakes in it on purpose, to demo the scanner on a real account.
# Only use it in a personal test account.
#
#   terraform apply                   builds the lab with the mistakes
#   terraform apply -var fixed=true   fixes them, so the next scan shows closed risks
#   terraform destroy                 removes everything

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

variable "fixed" {
  description = "Set to true to fix the planted mistakes"
  type        = bool
  default     = false
}

variable "region" {
  type    = string
  default = "us-east-2"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { project = "compliance-scanner-lab" }
  }
}

# Mistake 1: SSH open to everyone.
# Nothing is attached to this group, so no real server is exposed.
resource "aws_security_group" "ssh" {
  name        = "scanner-lab-ssh"
  description = "Lab group for compliance-scanner"

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.fixed ? ["10.0.0.0/8"] : ["0.0.0.0/0"]
  }
}

# Mistake 2: a console user without MFA. The user has no permissions at all.
# The random password ends up in terraform.tfstate, so never commit that file (.gitignore covers it).
resource "aws_iam_user" "no_mfa" {
  name          = "scanner-lab-user"
  force_destroy = true
}

resource "aws_iam_user_login_profile" "no_mfa" {
  count                   = var.fixed ? 0 : 1
  user                    = aws_iam_user.no_mfa.name
  password_length         = 32
  password_reset_required = true
}

# Mistake 3: an empty bucket, tagged as confidential, that accepts plain HTTP.
resource "aws_s3_bucket" "files" {
  bucket_prefix = "scanner-lab-"
  force_destroy = true
  tags          = { "data-class" = "confidential" }
}

resource "aws_s3_bucket_policy" "tls_only" {
  count  = var.fixed ? 1 : 0
  bucket = aws_s3_bucket.files.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.files.arn, "${aws_s3_bucket.files.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# Mistake 4: EBS volumes are not encrypted by default.
resource "aws_ebs_encryption_by_default" "this" {
  enabled = var.fixed
}

output "next_step" {
  value = "Run: python -m scanner scan --profile scanner --region ${var.region}"
}
