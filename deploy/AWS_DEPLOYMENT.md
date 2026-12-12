# AWS ECS/Fargate Least-Privilege Deployment Guide for OASIS

This guide deploys the OASIS (`Oasis-for-Splunk`) FastAPI + LangGraph security gateway to **Amazon ECS on AWS Fargate** using a non-root container image (`Dockerfile`), **AWS Secrets Manager** secret injection (zero `.env` files baked into the image), and tightly restricted IAM & VPC Security Groups.

---

## 1. Prerequisites

- AWS CLI v2 configured with permissions to create ECR repositories, Secrets Manager secrets, CloudWatch log groups, IAM roles, and ECS services.
- Docker Engine (or Docker Buildx) for building `linux/amd64` images.
- Target VPC with private subnets for Fargate tasks and an internal or TLS-terminated Application Load Balancer (ALB).

```bash
export AWS_REGION="us-east-1"
export AWS_ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
export ECR_REPO="${AWS_ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com/oasis-gateway"
```

---

## 2. Build & Push the Non-Root Container Image

`.dockerignore` explicitly excludes `.env`, `.git`, `tests/`, and runtime logs so no local secrets can enter the build context.

```bash
# Create ECR repository with immutable tags and scan-on-push enabled
aws ecr create-repository \
  --repository-name oasis-gateway \
  --image-tag-mutability IMMUTABLE \
  --image-scanning-configuration scanOnPush=true \
  --region "${AWS_REGION}"

# Authenticate Docker to ECR
aws ecr get-login-password --region "${AWS_REGION}" \
  | docker login --username AWS --password-stdin "${AWS_ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com"

# Build and push tagged release image
docker build --platform linux/amd64 -t oasis-gateway:v2.0.0 .
docker tag oasis-gateway:v2.0.0 "${ECR_REPO}:v2.0.0"
docker push "${ECR_REPO}:v2.0.0"
```

---

## 3. Store Runtime Secrets in AWS Secrets Manager (`oasis/*`)

Create one JSON secret (or individual secrets under the `oasis/` prefix) so the IAM policy in `deploy/iam-policy-oasis-ecs.json` scopes access strictly to `arn:aws:secretsmanager:${AWS_REGION}:${AWS_ACCOUNT_ID}:secret:oasis/*`:

```bash
aws secretsmanager create-secret \
  --name "oasis/gateway-runtime" \
  --description "OASIS AI security gateway runtime secrets" \
  --region "${AWS_REGION}" \
  --secret-string '{
    "SPLUNK_HEC_TOKEN": "<splunk-hec-token>",
    "LLM_API_KEY": "<openai-compatible-llm-api-key>",
    "OASIS_JWT_SECRET": "<64-byte-random-hex-secret>",
    "OASIS_AGENT_API_KEYS": "{\"ThreatHunter-v2\":\"<key1>\",\"NetMonitor-v1\":\"<key2>\",\"IncidentBot-v1\":\"<key3>\",\"ComplianceBot-v1\":\"<key4>\"}"
  }'
```

Create the dedicated CloudWatch log group:

```bash
aws logs create-log-group \
  --log-group-name "/ecs/oasis-gateway" \
  --region "${AWS_REGION}"
aws logs put-retention-policy \
  --log-group-name "/ecs/oasis-gateway" \
  --retention-in-days 90 \
  --region "${AWS_REGION}"
```

---

## 4. Attach Least-Privilege IAM Policy

Replace `${AWS_REGION}` and `${AWS_ACCOUNT_ID}` in `deploy/iam-policy-oasis-ecs.json`, then attach it to your ECS Task Execution Role (`oasis-ecs-execution-role`):

```bash
sed -e "s/\${AWS_REGION}/${AWS_REGION}/g" \
    -e "s/\${AWS_ACCOUNT_ID}/${AWS_ACCOUNT_ID}/g" \
    deploy/iam-policy-oasis-ecs.json > /tmp/oasis-iam-rendered.json

aws iam create-policy \
  --policy-name OasisEcsLeastPrivilegePolicy \
  --policy-document file:///tmp/oasis-iam-rendered.json
```

> **Note:** Keep the ECS **Task Role** (`taskRoleArn`) separate with zero Secrets Manager permissions if the application only consumes secrets injected via ECS `secrets` environment variables at container startup.

---

## 5. ECS Fargate Task Definition Snippet (Secret Injection)

Inject secrets from AWS Secrets Manager directly into container environment variables at launch—no `.env` file is written to disk:

```json
{
  "family": "oasis-gateway",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "512",
  "memory": "1024",
  "executionRoleArn": "arn:aws:iam::<AWS_ACCOUNT_ID>:role/oasis-ecs-execution-role",
  "taskRoleArn": "arn:aws:iam::<AWS_ACCOUNT_ID>:role/oasis-ecs-task-role",
  "containerDefinitions": [
    {
      "name": "oasis-gateway",
      "image": "<AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/oasis-gateway:v2.0.0",
      "essential": true,
      "user": "10001:10001",
      "portMappings": [
        { "containerPort": 8001, "protocol": "tcp" }
      ],
      "environment": [
        { "name": "SPLUNK_HOST", "value": "splunk-hec.internal.corp" },
        { "name": "SPLUNK_HEC_PORT", "value": "8088" },
        { "name": "SPLUNK_INDEX", "value": "main" },
        { "name": "SPLUNK_SOURCETYPE", "value": "sentinelguard" },
        { "name": "LLM_BASE_URL", "value": "https://api.openai.com/v1" },
        { "name": "LLM_MODEL", "value": "gpt-4o-mini" },
        { "name": "OASIS_V1_REQUIRE_AUTH", "value": "true" }
      ],
      "secrets": [
        {
          "name": "SPLUNK_HEC_TOKEN",
          "valueFrom": "arn:aws:secretsmanager:<AWS_REGION>:<AWS_ACCOUNT_ID>:secret:oasis/gateway-runtime:SPLUNK_HEC_TOKEN::"
        },
        {
          "name": "LLM_API_KEY",
          "valueFrom": "arn:aws:secretsmanager:<AWS_REGION>:<AWS_ACCOUNT_ID>:secret:oasis/gateway-runtime:LLM_API_KEY::"
        },
        {
          "name": "OASIS_JWT_SECRET",
          "valueFrom": "arn:aws:secretsmanager:<AWS_REGION>:<AWS_ACCOUNT_ID>:secret:oasis/gateway-runtime:OASIS_JWT_SECRET::"
        },
        {
          "name": "OASIS_AGENT_API_KEYS",
          "valueFrom": "arn:aws:secretsmanager:<AWS_REGION>:<AWS_ACCOUNT_ID>:secret:oasis/gateway-runtime:OASIS_AGENT_API_KEYS::"
        }
      ],
      "healthCheck": {
        "command": [
          "CMD-SHELL",
          "python -c \"import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3); sys.exit(0 if r.status == 200 else 1)\""
        ],
        "interval": 30,
        "timeout": 5,
        "retries": 3,
        "startPeriod": 15
      },
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/oasis-gateway",
          "awslogs-region": "<AWS_REGION>",
          "awslogs-stream-prefix": "ecs"
        }
      }
    }
  ]
}
```

---

## 6. VPC Security Group Hardening (Ingress & Egress)

Deploy the Fargate service in **private subnets** (`assignPublicIp: DISABLED`) behind an ALB with TLS 1.3 termination:

### Ingress Rules (`sg-oasis-ecs-task`)
| Protocol | Port | Source | Purpose |
|---|---|---|---|
| TCP | `8001` | `sg-oasis-alb` (ALB Security Group only) | Forward authenticated API traffic (`/health`, `/v2/check_decision`, `/v2/retrieve`) |
| *All other ingress* | *Any* | *Denied by default* | Zero direct internet or lateral SSH access |

### Egress Rules (`sg-oasis-ecs-task`)
| Protocol | Port | Destination | Purpose |
|---|---|---|---|
| TCP | `8088` | Splunk HEC private CIDR / Security Group | Ship per-node & human-escalation JSON telemetry to Splunk HEC |
| TCP | `443` | VPC Interface Endpoints (`ecr.api`, `ecr.dkr`, `secretsmanager`, `logs`) + S3 Gateway Endpoint | Pull ECR images, fetch `oasis/*` secrets, emit CloudWatch logs privately |
| TCP | `443` | NAT Gateway / egress firewall allowlisting `services.nvd.nist.gov` & configured `LLM_BASE_URL` | Live NIST NVD CVE verification & OpenAI-compatible LLM calls |
| *All other egress* | *Any* | *Denied* | Prevent arbitrary C2 or data exfiltration from compromised dependencies |
