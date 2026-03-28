# eventogy-devops-platform-poc

A proof-of-concept demonstrating AWS infrastructure management, CI/CD pipeline design,
ISO 27001 / Cyber Essentials compliance tooling, Docker containerisation, and Terraform
IaC — aligned to the Eventogy DevOps Engineer role.

## Tech Stack (from JD)

- **Cloud:** AWS EC2, RDS (MySQL/PostgreSQL), S3, IAM, VPC, Route 53, CloudFront
- **CI/CD:** GitHub Actions, AWS CodePipeline / CodeBuild
- **Containers:** Docker (multi-stage PHP builds), AWS ECS / Fargate
- **IaC:** Terraform, CloudFormation stubs
- **Monitoring:** AWS CloudWatch alarms, PagerDuty integration patterns
- **Security / Compliance:** ISO 27001, Cyber Essentials, AWS Secrets Manager, patch management
- **DR:** AWS Backup, RDS snapshots, S3 cross-region replication
- **Cost:** Right-sizing recommendations via AWS Cost Explorer patterns
- **Scripting:** Python (this POC), Bash

## Project Structure

```
eventogy-devops-platform-poc/
├── README.md
├── requirements.txt          # pytest only
├── src/
│   ├── __init__.py
│   ├── aws_infra.py          # EC2, RDS, S3, IAM, VPC, Route53, CloudFront, CloudWatch, cost, backup
│   ├── cicd_pipeline.py      # GitHub Actions, CodePipeline, CodeBuild, promotion logic
│   ├── security_compliance.py # ISO 27001, Cyber Essentials, patch mgmt, access review, GDPR
│   └── docker_terraform.py   # Dockerfile analysis, Terraform stubs, plan parsing, DR, Secrets Manager
└── tests/
    ├── __init__.py
    └── test_poc.py           # 90+ standalone pytest tests
```

## Setup

```bash
pip install -r requirements.txt
```

## Run Tests

```bash
pytest tests/ -v
```

Expected output: **90+ tests passing**.

## Key Modules

| Module | What It Demonstrates |
|--------|---------------------|
| `aws_infra.py` | EC2/RDS/S3 data models, IAM policy analysis, VPC CIDR helpers, Route53 record builder, CloudFront config, CloudWatch alarm builder, right-sizing recommendations, AWS Backup plan builder |
| `cicd_pipeline.py` | GitHub Actions workflow model & validation, PHP deploy workflow factory, secret extraction, CodePipeline/CodeBuild config builders, environment promotion logic |
| `security_compliance.py` | ISO 27001 control checklist & scoring, Cyber Essentials assessment, patch SLA tracking, access control review, hardcoded-secret scanning, GDPR data classification |
| `docker_terraform.py` | Dockerfile parser & security analyser, PHP multi-stage Dockerfile generator, Terraform HCL stub generators (EC2/S3/RDS/ECS), plan summary parser, DR config model, Secrets Manager stub |
