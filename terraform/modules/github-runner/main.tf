# Ephemeral GitHub Actions runners inside the VPC of one Bastion Config.
#
# Each runner takes ONE job and is then replaced: it asks GitHub for a
# single-job ("just in time") runner configuration, runs the job, and the
# instance terminates itself; the Auto Scaling group starts the next one.
# Nothing reaches a runner from outside (no inbound rule, no SSH key, IMDSv2
# only). Outbound it reaches GitHub and the download sites on 443, and the
# Bastion Config instance on its console port.
#
# A runner holds no Bastion Config credential and no AWS access for deployments. The
# job's OIDC token is its identity: remotepoint asks Bastion Config for a deploy run
# with it, and an approved run gets its AWS session and pipeline secrets from
# Bastion Config, sealed to that run. The instance role only reads the GitHub token
# that registers runners.
#
# One runner group per environment, next to that environment's Bastion Config: dev,
# QA and prod each have their own.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

data "aws_ssm_parameter" "amazon_linux" {
  count = var.image_id == null ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  image_id = var.image_id != null ? var.image_id : nonsensitive(data.aws_ssm_parameter.amazon_linux[0].value)
  parameter_arn = format("arn:%s:ssm:%s:%s:parameter/%s", data.aws_partition.current.partition,
    data.aws_region.current.region, data.aws_caller_identity.current.account_id,
  trimprefix(var.github_token_parameter, "/"))
  tags = merge(var.tags, { "bastion-deploy-runner" = var.name })
}

resource "aws_security_group" "runner" {
  name        = "${var.name}-runner"
  description = "Bastion Config deploy runners: no inbound; GitHub and downloads on 443, Bastion Config on its console port"
  vpc_id      = var.vpc_id
  tags        = local.tags
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.runner.id
  description       = "GitHub, the runner, Terraform and remotepoint downloads, AWS APIs"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "bastion" {
  security_group_id            = aws_security_group.runner.id
  description                  = "The Bastion Config of this environment"
  ip_protocol                  = "tcp"
  from_port                    = var.bastion_port
  to_port                      = var.bastion_port
  referenced_security_group_id = var.bastion_security_group_id
}

resource "aws_vpc_security_group_ingress_rule" "into_bastion" {
  security_group_id            = var.bastion_security_group_id
  description                  = "Bastion Config deploy runners (${var.name})"
  ip_protocol                  = "tcp"
  from_port                    = var.bastion_port
  to_port                      = var.bastion_port
  referenced_security_group_id = aws_security_group.runner.id
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "runner" {
  statement {
    sid       = "ReadTheRunnerRegistrationToken"
    actions   = ["ssm:GetParameter"]
    resources = [local.parameter_arn]
  }

  dynamic "statement" {
    for_each = var.github_token_kms_key_arn == null ? [] : [var.github_token_kms_key_arn]
    content {
      sid       = "DecryptTheRunnerRegistrationToken"
      actions   = ["kms:Decrypt"]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role" "runner" {
  name               = "${var.name}-runner"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy" "runner" {
  name   = "registration-token"
  role   = aws_iam_role.runner.id
  policy = data.aws_iam_policy_document.runner.json
}

resource "aws_iam_instance_profile" "runner" {
  name = "${var.name}-runner"
  role = aws_iam_role.runner.name
  tags = local.tags
}

resource "aws_launch_template" "runner" {
  name_prefix                          = "${var.name}-runner-"
  image_id                             = local.image_id
  instance_type                        = var.instance_type
  instance_initiated_shutdown_behavior = "terminate"
  vpc_security_group_ids               = [aws_security_group.runner.id]
  update_default_version               = true

  iam_instance_profile {
    arn = aws_iam_instance_profile.runner.arn
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = 30
      volume_type           = "gp3"
      encrypted             = true
      delete_on_termination = true
    }
  }

  user_data = base64encode(templatefile("${path.module}/runner.sh.tpl", {
    github_scope       = var.github_scope
    token_parameter    = var.github_token_parameter
    region             = data.aws_region.current.region
    runner_name        = var.name
    runner_labels      = join(",", concat(["self-hosted"], var.runner_labels))
    runner_version     = var.runner_version
    runner_sha256      = var.runner_sha256
    remotepoint_url    = var.remotepoint_url
    remotepoint_sha256 = var.remotepoint_sha256
    terraform_version  = var.terraform_version
    terraform_sha256   = var.terraform_sha256
  }))

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = "${var.name}-runner" })
  }

  tags = local.tags
}

resource "aws_autoscaling_group" "runner" {
  name                = "${var.name}-runner"
  vpc_zone_identifier = var.subnet_ids
  min_size            = var.waiting_runners
  max_size            = var.waiting_runners
  desired_capacity    = var.waiting_runners
  health_check_type   = "EC2"

  # AWS may refuse the first launch while the new instance profile is not yet
  # known everywhere; the group tries again by itself, so apply waits for it.
  ignore_failed_scaling_activities = true

  launch_template {
    id      = aws_launch_template.runner.id
    version = aws_launch_template.runner.latest_version
  }

  instance_refresh {
    strategy = "Rolling"
  }

  dynamic "tag" {
    for_each = local.tags
    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = false
    }
  }
}
