# IAM role censcan's report job assumes (GitHub OIDC) to write scan results into the
# existing ci-triage bucket. Write-only, scoped to the bucket prefix. The ci-triage MCP
# server keeps its own read-only identity.
#   terraform init && terraform apply -var bucket_name=<your ci-triage bucket>
# Then: org secret CENSCAN_AWS_ROLE_ARN = output role_arn

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

variable "bucket_name" {
  type        = string
  description = "The ci-triage scan results bucket (SCAN_RESULTS_S3_BUCKET)."
}

variable "bucket_prefix" {
  type        = string
  default     = ""
  description = "Must equal SCAN_RESULTS_S3_PREFIX on both sides. Empty = bucket root."
}

variable "github_org" {
  type    = string
  default = "kere-sifon"
}

# GitHub's OIDC sub claim now carries immutable IDs: repo:<org>@<org id>/<repo>@<repo id>:...
# Matching on the org ID means a renamed or re-registered "kere-sifon" can't assume this role.
variable "github_org_id" {
  type    = string
  default = "266781953"
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

provider "aws" {
  region = var.aws_region
}

# Created once per account; Ci-mvp's role already relies on it.
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values = [
        "repo:${var.github_org}@${var.github_org_id}/*", # current format (with IDs)
        "repo:${var.github_org}/*",                       # older format, in case a token still uses it
      ]
    }
  }
}

resource "aws_iam_role" "censcan" {
  name                 = "censcan-scan-upload"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "put" {
  statement {
    actions   = ["s3:PutObject"]
    resources = ["arn:aws:s3:::${var.bucket_name}/${var.bucket_prefix != "" ? "${trim(var.bucket_prefix, "/")}/" : ""}*"]
  }
}

resource "aws_iam_role_policy" "put" {
  name   = "censcan-put-scan-results"
  role   = aws_iam_role.censcan.id
  policy = data.aws_iam_policy_document.put.json
}

output "role_arn" {
  value = aws_iam_role.censcan.arn
}
