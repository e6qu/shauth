locals {
  tags                    = merge(var.tags, { service = "shauth", managed-by = "terraform" })
  public_url              = "https://${var.domain_name}"
  invitation_email_domain = split("@", var.invitation_email_from)[1]
  # The cluster ARN names the partition and account this module deploys into,
  # without a provider lookup.
  aws_partition             = split(":", var.ecs_cluster_arn)[1]
  aws_account_id            = split(":", var.ecs_cluster_arn)[4]
  log_group_name            = coalesce(var.log_group_name, "/shauth/${var.name}")
  entra_enabled             = var.entra_tenant_id != null && var.entra_client_id != null && var.entra_oauth_secret_arn != null
  owns_api_gateway_vpc_link = var.create_api_gateway_vpc_link
  api_gateway_vpc_link_id = (
    local.owns_api_gateway_vpc_link
    ? aws_apigatewayv2_vpc_link.this[0].id
    : var.api_gateway_vpc_link_id
  )
  api_gateway_vpc_link_security_group_id = (
    local.owns_api_gateway_vpc_link
    ? aws_security_group.api_link[0].id
    : var.api_gateway_vpc_link_security_group_id
  )
  shauth_environment = concat([
    { name = "SHAUTH_LISTEN_ADDRESS", value = ":8080" },
    { name = "SHAUTH_PUBLIC_URL", value = local.public_url },
    { name = "HYDRA_ADMIN_URL", value = "http://127.0.0.1:4445" },
    { name = "HYDRA_PUBLIC_INTERNAL_URL", value = "http://127.0.0.1:4444" },
    { name = "GITHUB_CLIENT_ID", value = var.github_client_id },
    { name = "GITHUB_DEVELOPER_TEAM", value = var.github_developer_team },
    { name = "GITHUB_ADMIN_TEAM", value = var.github_admin_team },
    { name = "SHAUTH_BOOTSTRAP_ADMIN_EMAIL", value = var.bootstrap_admin_email },
    { name = "SHAUTH_SES_REGION", value = var.region },
    { name = "SHAUTH_INVITATION_EMAIL_FROM", value = var.invitation_email_from },
    { name = "SHAUTH_RUNTIME_CONFIG_VERSION", value = aws_secretsmanager_secret_version.runtime.version_id },
    { name = "SHAUTH_VALIDATOR_CONFIG_VERSION", value = aws_secretsmanager_secret_version.validator.version_id },
    { name = "SHAUTH_VALIDATION_STATUS_CONFIG_VERSION", value = aws_secretsmanager_secret_version.validation_status.version_id },
    { name = "SHAUTH_SESSION_RESET_CONFIG_VERSION", value = aws_secretsmanager_secret_version.session_reset.version_id },
    { name = "SHAUTH_ADMIN_API_READ_CONFIG_VERSION", value = aws_secretsmanager_secret_version.admin_api_reader.version_id },
    { name = "SHAUTH_ADMIN_API_WRITE_CONFIG_VERSION", value = aws_secretsmanager_secret_version.admin_api_writer.version_id },
    { name = "SHAUTH_VALIDATION_USERNAME", value = "shauth-validator" },
    { name = "SHAUTH_VALIDATION_EMAIL", value = "shauth-validator@${local.invitation_email_domain}" },
    ], local.entra_enabled ? [
    { name = "ENTRA_TENANT_ID", value = var.entra_tenant_id },
    { name = "ENTRA_CLIENT_ID", value = var.entra_client_id },
  ] : [])
  # Every AWS Secrets Manager secret the Shauth task must read. The execution
  # role enumerates these explicitly, so a secret injected into the container
  # without an entry here leaves the task unable to start.
  execution_secret_arns = concat([
    aws_secretsmanager_secret.runtime.arn,
    aws_secretsmanager_secret.validator.arn,
    aws_secretsmanager_secret.validation_status.arn,
    aws_secretsmanager_secret.session_reset.arn,
    aws_secretsmanager_secret.admin_api_reader.arn,
    aws_secretsmanager_secret.admin_api_writer.arn,
    var.github_oauth_secret_arn,
    var.database_url_secret_arn,
    var.hydra_database_url_secret_arn,
  ], local.entra_enabled ? [var.entra_oauth_secret_arn] : [])

  # Chromium leaves helper processes behind when a validation run is stopped;
  # an init process reaps them so they cannot accumulate across runs.
  validator_linux_parameters = { initProcessEnabled = true }

  # Ory Hydra's settings. Compose sets the same values for the local stack.
  # Every token Hydra issues, including each refresh, is first confirmed by
  # Shauth's token hook in the same task.
  hydra_environment = [
    { name = "URLS_SELF_ISSUER", value = local.public_url },
    { name = "URLS_LOGIN", value = "${local.public_url}/oauth/login" },
    { name = "URLS_CONSENT", value = "${local.public_url}/oauth/consent" },
    { name = "URLS_DEVICE_VERIFICATION", value = "${local.public_url}/oauth/device" },
    { name = "URLS_DEVICE_SUCCESS", value = "${local.public_url}/oauth/device/complete" },
    { name = "URLS_LOGOUT", value = "${local.public_url}/oauth/logout" },
    { name = "URLS_POST_LOGOUT_REDIRECT", value = "${local.public_url}/signed-out" },
    { name = "URLS_ERROR", value = "${local.public_url}/oauth/error" },
    { name = "TTL_ACCESS_TOKEN", value = "15m" },
    { name = "TTL_REFRESH_TOKEN", value = "720h" },
    { name = "TTL_ID_TOKEN", value = "15m" },
    { name = "TTL_AUTH_CODE", value = "10m" },
    { name = "STRATEGIES_ACCESS_TOKEN", value = "jwt" },
    { name = "SERVE_COOKIES_SAME_SITE_MODE", value = "Lax" },
    { name = "SQA_OPT_OUT", value = "true" },
    { name = "OAUTH2_TOKEN_HOOK_URL", value = "http://localhost:8080/internal/hydra/token-hook" },
    { name = "OAUTH2_PKCE_ENFORCED_FOR_PUBLIC_CLIENTS", value = "true" },
    { name = "OAUTH2_TOKEN_HOOK_AUTH_TYPE", value = "api_key" },
    { name = "OAUTH2_TOKEN_HOOK_AUTH_CONFIG_IN", value = "header" },
    { name = "OAUTH2_TOKEN_HOOK_AUTH_CONFIG_NAME", value = "Authorization" },
  ]
  hydra_secrets = [
    { name = "DSN", valueFrom = var.hydra_database_url_secret_arn },
    { name = "SECRETS_SYSTEM_0", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:HYDRA_SYSTEM_SECRET::" },
    { name = "OAUTH2_TOKEN_HOOK_AUTH_CONFIG_VALUE", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:HYDRA_TOKEN_HOOK_AUTHORIZATION::" },
  ]
  shauth_secrets = concat([
    { name = "DATABASE_URL", valueFrom = var.database_url_secret_arn },
    { name = "GITHUB_CLIENT_SECRET", valueFrom = "${var.github_oauth_secret_arn}:client_secret::" },
    { name = "SHAUTH_BOOTSTRAP_ADMIN_PASSWORD", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:SHAUTH_BOOTSTRAP_ADMIN_PASSWORD::" },
    { name = "SHAUTH_BOOTSTRAP_APPS_JSON", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:SHAUTH_BOOTSTRAP_APPS_JSON::" },
    { name = "SHAUTH_MONITORING_SOURCES_JSON", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:SHAUTH_MONITORING_SOURCES_JSON::" },
    { name = "SHAUTH_VALIDATOR_TOKEN", valueFrom = "${aws_secretsmanager_secret.validator.arn}:SHAUTH_VALIDATOR_TOKEN::" },
    { name = "SHAUTH_VALIDATION_STATUS_TOKEN", valueFrom = "${aws_secretsmanager_secret.validation_status.arn}:SHAUTH_VALIDATION_STATUS_TOKEN::" },
    { name = "SHAUTH_SESSION_RESET_TOKEN", valueFrom = "${aws_secretsmanager_secret.session_reset.arn}:SHAUTH_SESSION_RESET_TOKEN::" },
    { name = "SHAUTH_ADMIN_API_READ_TOKEN", valueFrom = "${aws_secretsmanager_secret.admin_api_reader.arn}:SHAUTH_ADMIN_API_READ_TOKEN::" },
    { name = "SHAUTH_ADMIN_API_WRITE_TOKEN", valueFrom = "${aws_secretsmanager_secret.admin_api_writer.arn}:SHAUTH_ADMIN_API_WRITE_TOKEN::" },
    { name = "SHAUTH_TOKEN_HOOK_TOKEN", valueFrom = "${aws_secretsmanager_secret.runtime.arn}:SHAUTH_TOKEN_HOOK_TOKEN::" },
    ], local.entra_enabled ? [
    { name = "ENTRA_CLIENT_SECRET", valueFrom = "${var.entra_oauth_secret_arn}:client_secret::" },
  ] : [])
}

moved {
  from = aws_security_group.api_link
  to   = aws_security_group.api_link[0]
}

moved {
  from = aws_apigatewayv2_vpc_link.this
  to   = aws_apigatewayv2_vpc_link.this[0]
}

resource "aws_cloudwatch_log_group" "this" {
  name              = local.log_group_name
  retention_in_days = 30
  kms_key_id        = aws_kms_key.data.arn
  tags              = local.tags
  # CloudWatch Logs checks that it may use the key when the group is
  # created, so the key policy admitting it must exist first.
  depends_on = [aws_kms_key_policy.data]
}

resource "aws_kms_key" "data" {
  description             = "Encrypts Shauth operational logs and credentials"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = local.tags
}

# CloudWatch Logs encrypts with a customer managed key only when the key
# policy itself admits the regional Logs service for this log group; IAM
# alone cannot grant it. The account statement keeps IAM policies, such as
# the execution roles' Secrets Manager decrypt grant below, effective.
data "aws_iam_policy_document" "data_key" {
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.aws_partition}:iam::${local.aws_account_id}:root"]
    }
  }
  statement {
    sid       = "CloudWatchLogsForThisLogGroup"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.aws_partition}:logs:${var.region}:${local.aws_account_id}:log-group:${local.log_group_name}"]
    }
  }
}

resource "aws_kms_key_policy" "data" {
  key_id = aws_kms_key.data.id
  policy = data.aws_iam_policy_document.data_key.json
}

resource "aws_security_group" "task" {
  name_prefix = "${var.name}-task-"
  description = "Limits Shauth task ingress to the VPC Link and egress to HTTPS and DNS"
  vpc_id      = var.vpc_id
  ingress {
    description     = "HTTP from the API Gateway VPC Link"
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [local.api_gateway_vpc_link_security_group_id]
  }
  # trivy:ignore:AVD-AWS-0104 -- Shauth reaches registered HTTPS/OIDC coordinates; security groups cannot restrict by DNS name.
  egress {
    description = "HTTPS to configured identity providers and email service"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # trivy:ignore:AVD-AWS-0104 -- DNS resolvers are deployment-supplied and can be addressed only by CIDR.
  egress {
    description = "DNS over UDP"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # trivy:ignore:AVD-AWS-0104 -- DNS resolvers are deployment-supplied and can be addressed only by CIDR.
  egress {
    description = "DNS over TCP"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = local.tags
}

resource "aws_security_group" "validator" {
  name_prefix = "${var.name}-validator-"
  description = "Outbound-only browser validation worker"
  vpc_id      = var.vpc_id
  # trivy:ignore:AVD-AWS-0104 -- The validator reaches the registered HTTPS application origins; security groups cannot restrict by DNS name.
  egress {
    description = "HTTPS to Shauth and registered applications"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # trivy:ignore:AVD-AWS-0104 -- DNS resolvers are deployment-supplied and can be addressed only by CIDR.
  egress {
    description = "DNS over UDP"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # trivy:ignore:AVD-AWS-0104 -- DNS resolvers are deployment-supplied and can be addressed only by CIDR.
  egress {
    description = "DNS over TCP"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = local.tags
}

resource "aws_security_group" "api_link" {
  count       = local.owns_api_gateway_vpc_link ? 1 : 0
  name_prefix = "${var.name}-api-link-"
  vpc_id      = var.vpc_id
  tags        = local.tags
}

// This rule is separate from either security group so the task can admit the
// VPC Link while the VPC Link is restricted to the task, without a cycle.
resource "aws_vpc_security_group_egress_rule" "api_link_to_task" {
  count                        = local.owns_api_gateway_vpc_link ? 1 : 0
  description                  = "Private VPC Link traffic to Shauth"
  security_group_id            = aws_security_group.api_link[0].id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  referenced_security_group_id = aws_security_group.task.id
}

resource "random_password" "hydra" {
  length  = 48
  special = false
}
resource "random_password" "bootstrap" {
  length  = 40
  special = false
}
resource "random_password" "validator_token" {
  length  = 64
  special = false
}
resource "random_password" "validation_status_token" {
  length  = 64
  special = false
}
resource "random_password" "session_reset_token" {
  length  = 64
  special = false
}
resource "random_password" "admin_api_read_token" {
  length  = 64
  special = false
}
resource "random_password" "admin_api_write_token" {
  length  = 64
  special = false
}
# Authenticates Ory Hydra's token hook call to Shauth inside the task. Only the
# two containers of one task hold it, so it lives in the runtime secret.
resource "random_password" "token_hook_token" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "runtime" {
  name                    = "${var.name}/runtime"
  recovery_window_in_days = 7
  kms_key_id              = aws_kms_key.data.arn
  tags                    = local.tags
}

resource "aws_secretsmanager_secret_version" "runtime" {
  secret_id = aws_secretsmanager_secret.runtime.id
  secret_string = jsonencode({
    HYDRA_SYSTEM_SECRET             = random_password.hydra.result
    SHAUTH_BOOTSTRAP_ADMIN_PASSWORD = random_password.bootstrap.result
    SHAUTH_BOOTSTRAP_APPS_JSON      = jsonencode(var.bootstrap_apps)
    SHAUTH_MONITORING_SOURCES_JSON  = jsonencode(var.monitoring_sources)
    SHAUTH_TOKEN_HOOK_TOKEN         = random_password.token_hook_token.result
    HYDRA_TOKEN_HOOK_AUTHORIZATION  = "Bearer ${random_password.token_hook_token.result}"
  })
}

resource "aws_secretsmanager_secret" "validator" {
  name                    = "${var.name}/validator"
  recovery_window_in_days = 7
  kms_key_id              = aws_kms_key.data.arn
  tags                    = local.tags
}

resource "aws_secretsmanager_secret_version" "validator" {
  secret_id = aws_secretsmanager_secret.validator.id
  secret_string = jsonencode({
    SHAUTH_VALIDATOR_TOKEN = random_password.validator_token.result
  })
}

resource "aws_secretsmanager_secret" "validation_status" {
  name                    = "${var.name}/validation-status-reader"
  recovery_window_in_days = 7
  kms_key_id              = aws_kms_key.data.arn
  tags                    = local.tags
}

resource "aws_secretsmanager_secret_version" "validation_status" {
  secret_id = aws_secretsmanager_secret.validation_status.id
  secret_string = jsonencode({
    SHAUTH_VALIDATION_STATUS_TOKEN = random_password.validation_status_token.result
  })
}

# Each closed-API credential authorizes a distinct security boundary and lives
# in its own secret, so an operator or agent can be granted exactly one of them
# without also receiving the others or the runtime secret.
resource "aws_secretsmanager_secret" "session_reset" {
  name                    = "${var.name}/session-reset"
  recovery_window_in_days = 7
  kms_key_id              = aws_kms_key.data.arn
  tags                    = local.tags
}

resource "aws_secretsmanager_secret_version" "session_reset" {
  secret_id = aws_secretsmanager_secret.session_reset.id
  secret_string = jsonencode({
    SHAUTH_SESSION_RESET_TOKEN = random_password.session_reset_token.result
  })
}

resource "aws_secretsmanager_secret" "admin_api_reader" {
  name                    = "${var.name}/admin-api-reader"
  recovery_window_in_days = 7
  kms_key_id              = aws_kms_key.data.arn
  tags                    = local.tags
}

resource "aws_secretsmanager_secret_version" "admin_api_reader" {
  secret_id = aws_secretsmanager_secret.admin_api_reader.id
  secret_string = jsonencode({
    SHAUTH_ADMIN_API_READ_TOKEN = random_password.admin_api_read_token.result
  })
}

resource "aws_secretsmanager_secret" "admin_api_writer" {
  name                    = "${var.name}/admin-api-writer"
  recovery_window_in_days = 7
  kms_key_id              = aws_kms_key.data.arn
  tags                    = local.tags
}

resource "aws_secretsmanager_secret_version" "admin_api_writer" {
  secret_id = aws_secretsmanager_secret.admin_api_writer.id
  secret_string = jsonencode({
    SHAUTH_ADMIN_API_WRITE_TOKEN = random_password.admin_api_write_token.result
  })
}

resource "aws_ses_domain_identity" "invitations" {
  domain = local.invitation_email_domain
}

resource "aws_route53_record" "ses_identity" {
  zone_id = var.hosted_zone_id
  name    = "_amazonses.${local.invitation_email_domain}"
  type    = "TXT"
  ttl     = 600
  records = [aws_ses_domain_identity.invitations.verification_token]
}

resource "aws_ses_domain_dkim" "invitations" {
  domain = aws_ses_domain_identity.invitations.domain
}

resource "aws_route53_record" "ses_dkim" {
  count   = 3
  zone_id = var.hosted_zone_id
  name    = "${aws_ses_domain_dkim.invitations.dkim_tokens[count.index]}._domainkey.${local.invitation_email_domain}"
  type    = "CNAME"
  ttl     = 600
  records = ["${aws_ses_domain_dkim.invitations.dkim_tokens[count.index]}.dkim.amazonses.com"]
}

data "aws_iam_policy_document" "task_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}
resource "aws_iam_role" "execution" {
  name_prefix        = "${var.name}-execution-"
  assume_role_policy = data.aws_iam_policy_document.task_assume.json
  tags               = local.tags
}
resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:${local.aws_partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "validator_execution" {
  name_prefix        = "${var.name}-validator-execution-"
  assume_role_policy = data.aws_iam_policy_document.task_assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy_attachment" "validator_execution" {
  role       = aws_iam_role.validator_execution.name
  policy_arn = "arn:${local.aws_partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "validator_secrets" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.validator.arn]
  }
  # The secrets are encrypted with the module's key; Secrets Manager
  # decrypts with the caller's permission, and only on its behalf.
  statement {
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.data.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "validator_secrets" {
  name   = "read-validation-secrets"
  role   = aws_iam_role.validator_execution.id
  policy = data.aws_iam_policy_document.validator_secrets.json
}
data "aws_iam_policy_document" "secrets" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = local.execution_secret_arns
  }
  # The secrets are encrypted with the module's key; Secrets Manager
  # decrypts with the caller's permission, and only on its behalf.
  statement {
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.data.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }
}

# The Microsoft Entra ID connector is validated by variable validation rather
# than a check block: a check assertion only emits a warning, so a partial
# connector configuration would otherwise apply silently and disable the
# connector instead of failing the plan.
data "aws_iam_policy_document" "task" {
  statement {
    actions   = ["ses:SendEmail", "ses:SendRawEmail", "ses:GetEmailIdentity"]
    resources = [aws_ses_domain_identity.invitations.arn]
  }
}
resource "aws_iam_role_policy" "execution_secrets" {
  name   = "read-runtime-secrets"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.secrets.json
}
resource "aws_iam_role" "task" {
  name_prefix        = "${var.name}-task-"
  assume_role_policy = data.aws_iam_policy_document.task_assume.json
  tags               = local.tags
}
resource "aws_iam_role_policy" "task_ses" {
  name   = "send-invitations"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.task.json
}

resource "aws_service_discovery_private_dns_namespace" "this" {
  name = "${var.name}.internal"
  vpc  = var.vpc_id
  tags = local.tags
}
resource "aws_service_discovery_service" "this" {
  name = "${var.name}-srv"
  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.this.id
    dns_records {
      ttl  = 10
      type = "SRV"
    }
    routing_policy = "MULTIVALUE"
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_ecs_task_definition" "this" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }
  container_definitions = jsonencode([
    { name = "shauth-migrate", image = var.container_image, essential = false, entryPoint = ["/shauth-migrate"], environment = [{ name = "SHAUTH_MIGRATIONS_DIR", value = "/migrations" }], secrets = [{ name = "DATABASE_URL", valueFrom = var.database_url_secret_arn }], logConfiguration = { logDriver = "awslogs", options = { awslogs-group = aws_cloudwatch_log_group.this.name, awslogs-region = var.region, awslogs-stream-prefix = "migrate" } } },
    { name = "hydra-migrate", image = var.container_image, essential = false, entryPoint = ["/hydra"], command = ["migrate", "sql", "up", "--read-from-env", "--yes"], dependsOn = [{ containerName = "shauth-migrate", condition = "SUCCESS" }], secrets = [{ name = "DSN", valueFrom = var.hydra_database_url_secret_arn }], logConfiguration = { logDriver = "awslogs", options = { awslogs-group = aws_cloudwatch_log_group.this.name, awslogs-region = var.region, awslogs-stream-prefix = "hydra-migrate" } } },
    { name = "hydra", image = var.container_image, essential = true, entryPoint = ["/hydra"], command = ["serve", "all"], dependsOn = [{ containerName = "hydra-migrate", condition = "SUCCESS" }], environment = local.hydra_environment, secrets = local.hydra_secrets, portMappings = [{ containerPort = 4444, protocol = "tcp" }], logConfiguration = { logDriver = "awslogs", options = { awslogs-group = aws_cloudwatch_log_group.this.name, awslogs-region = var.region, awslogs-stream-prefix = "hydra" } } },
    { name = "shauth", image = var.container_image, essential = true, dependsOn = [{ containerName = "hydra", condition = "START" }], portMappings = [{ containerPort = 8080, protocol = "tcp" }], healthCheck = { command = ["CMD", "/shauth-healthcheck"], interval = 30, timeout = 5, retries = 3, startPeriod = 30 }, environment = local.shauth_environment, secrets = local.shauth_secrets, logConfiguration = { logDriver = "awslogs", options = { awslogs-group = aws_cloudwatch_log_group.this.name, awslogs-region = var.region, awslogs-stream-prefix = "shauth" } } }
  ])
  tags = local.tags
}

resource "aws_ecs_service" "this" {
  name            = var.name
  cluster         = var.ecs_cluster_arn
  task_definition = aws_ecs_task_definition.this.arn
  desired_count   = 1
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.task.id]
    assign_public_ip = false
  }
  service_registries {
    registry_arn   = aws_service_discovery_service.this.arn
    container_name = "shauth"
    container_port = 8080
  }
  # A release whose tasks never become healthy is rolled back to the last
  # working task definition instead of holding the apply until it times out.
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  wait_for_steady_state = true
  lifecycle { ignore_changes = [desired_count] }
  tags = local.tags
}

resource "aws_ecs_task_definition" "validator" {
  family                   = "${var.name}-validator"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.validator_execution.arn
  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }
  container_definitions = jsonencode([{
    name            = "shauth-validator"
    image           = var.validator_container_image
    essential       = true
    linuxParameters = local.validator_linux_parameters
    environment = [
      { name = "SHAUTH_URL", value = local.public_url },
      { name = "SHAUTH_VALIDATOR_CONFIG_VERSION", value = aws_secretsmanager_secret_version.validator.version_id },
    ]
    secrets = [
      { name = "SHAUTH_VALIDATOR_TOKEN", valueFrom = "${aws_secretsmanager_secret.validator.arn}:SHAUTH_VALIDATOR_TOKEN::" },
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.this.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "validator"
      }
    }
  }])
  tags = local.tags
}

resource "aws_ecs_service" "validator" {
  name            = "${var.name}-validator"
  cluster         = var.ecs_cluster_arn
  task_definition = aws_ecs_task_definition.validator.arn
  desired_count   = 1
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.validator.id]
    assign_public_ip = false
  }
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  wait_for_steady_state = true
  tags                  = local.tags
}

resource "aws_apigatewayv2_vpc_link" "this" {
  count              = local.owns_api_gateway_vpc_link ? 1 : 0
  name               = var.name
  subnet_ids         = var.private_subnet_ids
  security_group_ids = [aws_security_group.api_link[0].id]
  tags               = local.tags
}
resource "aws_apigatewayv2_api" "this" {
  name                         = var.name
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = true
  tags                         = local.tags
}
resource "aws_apigatewayv2_integration" "this" {
  api_id                 = aws_apigatewayv2_api.this.id
  integration_type       = "HTTP_PROXY"
  integration_uri        = aws_service_discovery_service.this.arn
  integration_method     = "ANY"
  connection_type        = "VPC_LINK"
  connection_id          = local.api_gateway_vpc_link_id
  payload_format_version = "1.0"
}
resource "aws_apigatewayv2_route" "this" {
  api_id    = aws_apigatewayv2_api.this.id
  route_key = "$default"
  target    = "integrations/${aws_apigatewayv2_integration.this.id}"
}
resource "aws_apigatewayv2_stage" "this" {
  api_id      = aws_apigatewayv2_api.this.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 50
    throttling_rate_limit  = 25
  }
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.this.arn
    format          = jsonencode({ requestId = "$context.requestId", sourceIp = "$context.identity.sourceIp", requestTime = "$context.requestTime", httpMethod = "$context.httpMethod", routeKey = "$context.routeKey", status = "$context.status", protocol = "$context.protocol", responseLength = "$context.responseLength" })
  }
  tags = local.tags
}

resource "aws_acm_certificate" "this" {
  domain_name       = var.domain_name
  validation_method = "DNS"
  tags              = local.tags
}
resource "aws_route53_record" "certificate" {
  for_each        = { for option in aws_acm_certificate.this.domain_validation_options : option.domain_name => option }
  zone_id         = var.hosted_zone_id
  name            = each.value.resource_record_name
  type            = each.value.resource_record_type
  records         = [each.value.resource_record_value]
  ttl             = 60
  allow_overwrite = true
}
resource "aws_acm_certificate_validation" "this" {
  certificate_arn         = aws_acm_certificate.this.arn
  validation_record_fqdns = [for record in aws_route53_record.certificate : record.fqdn]
}
resource "aws_apigatewayv2_domain_name" "this" {
  domain_name = var.domain_name
  domain_name_configuration {
    certificate_arn = aws_acm_certificate_validation.this.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}
resource "aws_apigatewayv2_api_mapping" "this" {
  api_id      = aws_apigatewayv2_api.this.id
  domain_name = aws_apigatewayv2_domain_name.this.id
  stage       = aws_apigatewayv2_stage.this.id
}
resource "aws_route53_record" "this" {
  zone_id = var.hosted_zone_id
  name    = var.domain_name
  type    = "A"
  alias {
    name                   = aws_apigatewayv2_domain_name.this.domain_name_configuration[0].target_domain_name
    zone_id                = aws_apigatewayv2_domain_name.this.domain_name_configuration[0].hosted_zone_id
    evaluate_target_health = false
  }
}
