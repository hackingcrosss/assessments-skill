---
name: cloud-testing-methodology
description: >
  Cloud penetration testing methodology for AWS/Azure/GCP, shared
  responsibility model, cloud-specific attack surfaces, testing guidelines
  per provider, identity-based attacks, storage misconfigurations, serverless
  testing, container security assessment. Use when performing cloud
  infrastructure penetration testing.
---

# Cloud Testing Methodology

## Purpose

Provide a structured methodology for penetration testing cloud infrastructure
across AWS, Azure, and GCP. Covers the shared responsibility model,
provider-specific attack surfaces, identity and access management testing,
storage security, serverless and container assessments, and compliance with
provider testing policies.

## Prerequisites

- Written authorization and provider notification (where required):
  - AWS: no prior approval needed (follows Acceptable Use Policy)
  - Azure: no prior approval needed (follows Rules of Engagement)
  - GCP: no prior approval needed (follows Acceptable Use Policy)
- Cloud CLI tools installed:
  ```bash
  # AWS CLI
  aws --version
  # Azure CLI
  az --version
  # GCP CLI
  gcloud --version
  ```
- Cloud-specific pentest tools: Pacu (AWS), ScoutSuite, Prowler, CloudMapper
- Test credentials with appropriate access levels
- Understanding of cloud networking, IAM, and service models

## Core Workflow

### Phase 1 -- Shared Responsibility Model Assessment

Understand what you can test based on the service model.

| Responsibility         | IaaS            | PaaS          | SaaS          |
|------------------------|-----------------|---------------|---------------|
| Data classification    | Customer        | Customer      | Customer      |
| Identity & access      | Customer        | Customer      | Customer      |
| Application security   | Customer        | Customer      | Provider      |
| Network controls       | Customer        | Shared        | Provider      |
| OS patching            | Customer        | Provider      | Provider      |
| Physical security      | Provider        | Provider      | Provider      |

**Scoping checklist:**
- [ ] Service model identified per asset (IaaS/PaaS/SaaS)
- [ ] Customer-responsible controls enumerated
- [ ] Provider testing policies reviewed
- [ ] Testing window and boundaries agreed upon
- [ ] Notification requirements fulfilled

### Phase 2 -- Cloud Reconnaissance

Discover cloud assets and configurations.

```bash
# Multi-cloud enumeration
# ScoutSuite - multi-provider audit
scout suite aws --profile target-profile
scout suite azure --cli
scout suite gcp --project-id target-project

# AWS reconnaissance
aws sts get-caller-identity
aws ec2 describe-instances --region us-east-1
aws s3 ls
aws iam list-users
aws iam list-roles
aws lambda list-functions --region us-east-1

# Azure reconnaissance
az account show
az vm list --output table
az storage account list --output table
az ad user list --output table
az functionapp list --output table

# GCP reconnaissance
gcloud config list
gcloud compute instances list
gcloud storage ls
gcloud iam service-accounts list
gcloud functions list

# Prowler for AWS security assessment
prowler aws -M csv,json -o prowler-results/

# External cloud asset discovery
# S3 bucket enumeration
python3 cloud_enum.py -k target-company
# Azure blob enumeration
# GCP bucket enumeration
```

### Phase 3 -- Identity and Access Management (IAM) Testing

IAM misconfigurations are the most common cloud vulnerability.

**AWS IAM Testing:**
```bash
# Enumerate current permissions
aws iam get-user
aws iam list-attached-user-policies --user-name current-user
aws iam list-user-policies --user-name current-user

# Check for privilege escalation paths
# Use Pacu for automated privesc
pacu
# Within Pacu:
# run iam__enum_permissions
# run iam__privesc_scan

# Check for overly permissive policies
aws iam get-policy-version \
    --policy-arn arn:aws:iam::123456789012:policy/PolicyName \
    --version-id v1

# Test for assume role misconfigurations
aws sts assume-role \
    --role-arn arn:aws:iam::TARGET_ACCOUNT:role/RoleName \
    --role-session-name test

# Check instance metadata for credentials (from compromised EC2)
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
TOKEN=$(curl -X PUT "http://169.254.169.254/latest/api/token" \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl -H "X-aws-ec2-metadata-token: $TOKEN" \
    http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE_NAME
```

**Azure IAM Testing:**
```bash
# Enumerate role assignments
az role assignment list --assignee current-user@target.com
az ad app list --all --output table

# Check for dangerous permissions
# Application.ReadWrite.All, RoleManagement.ReadWrite.Directory
az ad app permission list --id APP_ID

# Test managed identity (from compromised VM)
curl -H "Metadata: true" \
    "http://169.254.169.254/metadata/identity/oauth2/token?resource=https://management.azure.com/&api-version=2018-02-01"
```

**GCP IAM Testing:**
```bash
# Enumerate permissions
gcloud projects get-iam-policy PROJECT_ID
gcloud iam roles list --project PROJECT_ID

# Check service account keys
gcloud iam service-accounts keys list \
    --iam-account SA_NAME@PROJECT_ID.iam.gserviceaccount.com

# Test metadata server (from compromised instance)
curl -H "Metadata-Flavor: Google" \
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
```

### Phase 4 -- Storage Security Testing

Test for publicly accessible or misconfigured storage.

```bash
# AWS S3 testing
# Check bucket ACLs and policies
aws s3api get-bucket-acl --bucket target-bucket
aws s3api get-bucket-policy --bucket target-bucket
aws s3 ls s3://target-bucket/ --no-sign-request  # Test public access

# Test for common S3 misconfigurations
# Public read/write, overly permissive bucket policies
# Server-side encryption not enabled
aws s3api get-bucket-encryption --bucket target-bucket

# Azure Blob testing
# Check for public blob containers
curl "https://targetaccount.blob.core.windows.net/container?restype=container&comp=list"

# Test for shared access signatures (SAS) with excessive permissions
# Check SAS token expiration and IP restrictions

# GCP Cloud Storage testing
gsutil ls gs://target-bucket/
gsutil iam get gs://target-bucket/
# Check for allUsers or allAuthenticatedUsers access
```

### Phase 5 -- Network and Compute Testing

Test network segmentation and compute instance security.

```bash
# AWS VPC and security group analysis
aws ec2 describe-security-groups --output json | \
    jq '.SecurityGroups[] | select(.IpPermissions[].IpRanges[].CidrIp == "0.0.0.0/0")'

# Check for public-facing instances
aws ec2 describe-instances --filters "Name=ip-address,Values=*" \
    --query 'Reservations[].Instances[].{ID:InstanceId,IP:PublicIpAddress,SG:SecurityGroups}'

# Azure NSG analysis
az network nsg list --output table
az network nsg rule list --nsg-name NSG_NAME -g RESOURCE_GROUP --output table

# GCP firewall rules
gcloud compute firewall-rules list --format="table(name,network,direction,allowed,sourceRanges)"

# Test from compromised instance
# Internal network scanning
nmap -sn 10.0.0.0/16
# Test cross-VPC/VNet access
# Test access to management plane from data plane

# Container security (EKS/AKS/GKE)
kubectl get pods --all-namespaces
kubectl auth can-i --list
kubectl get secrets --all-namespaces
# Check for privileged containers
kubectl get pods -o json | jq '.items[].spec.containers[].securityContext'
```

### Phase 6 -- Serverless and PaaS Testing

Test Lambda, Azure Functions, and Cloud Functions.

```bash
# AWS Lambda testing
aws lambda get-function --function-name target-function
aws lambda get-policy --function-name target-function
# Check environment variables for secrets
aws lambda get-function-configuration --function-name target-function | \
    jq '.Environment.Variables'

# Test Lambda function URL (if configured)
curl https://LAMBDA_URL.lambda-url.us-east-1.on.aws/ -d '{"key":"value"}'

# Test event injection
# Craft malicious event payloads for Lambda triggers
# Test for command injection in event processing

# Azure Functions
az functionapp config appsettings list --name FUNC_NAME -g RESOURCE_GROUP
# Check for exposed function keys
# Test HTTP triggers with malicious input

# GCP Cloud Functions
gcloud functions describe FUNCTION_NAME
# Check for allUsers invoker permission
gcloud functions get-iam-policy FUNCTION_NAME

# Test for SSRF in serverless functions
# Cloud functions can access metadata endpoints
# Test: http://169.254.169.254/ from function context
```

### Phase 7 -- Reporting with Cloud Context

Structure findings with cloud-specific context and remediation.

**Finding template:**
```markdown
### Finding: S3 Bucket Allows Public Read Access

**Provider:** AWS
**Service:** S3
**Resource:** arn:aws:s3:::target-sensitive-data
**Severity:** Critical
**Shared Responsibility:** Customer (data classification and access control)

**Description:**
S3 bucket containing customer PII has a bucket policy allowing
s3:GetObject to Principal "*", enabling any unauthenticated user
to download all objects.

**Evidence:**
aws s3 ls s3://target-sensitive-data/ --no-sign-request
# Returns: listing of 47,000 customer data files

**Remediation:**
1. Remove public access: aws s3api put-public-access-block
2. Enable S3 Block Public Access at account level
3. Review and restrict bucket policy principals
4. Enable CloudTrail data events for audit logging
5. Enable SSE-S3 or SSE-KMS encryption
```

## Quick Reference

| Attack Surface        | AWS Service        | Azure Service      | GCP Service         |
|-----------------------|--------------------|--------------------|---------------------|
| Identity/IAM          | IAM, STS, SSO      | Azure AD, RBAC     | Cloud IAM            |
| Storage               | S3, EBS, EFS       | Blob, Disk, Files  | Cloud Storage, PD   |
| Compute               | EC2, ECS, EKS      | VM, ACI, AKS       | GCE, GKE, Cloud Run|
| Serverless            | Lambda             | Functions          | Cloud Functions      |
| Networking            | VPC, SG, NACL      | VNet, NSG          | VPC, Firewall Rules |
| Secrets               | Secrets Manager    | Key Vault          | Secret Manager       |
| Metadata              | 169.254.169.254    | 169.254.169.254    | metadata.google.int.|

| Tool          | Provider  | Purpose                               |
|---------------|-----------|---------------------------------------|
| Pacu          | AWS       | AWS exploitation framework            |
| Prowler       | AWS       | Security assessment and compliance    |
| ScoutSuite    | Multi     | Multi-cloud security auditing         |
| CloudMapper   | AWS       | Network visualization                 |
| ROADtools     | Azure     | Azure AD enumeration                  |
| AzureHound    | Azure     | Azure attack path mapping             |
| GCP IAM Priv  | GCP       | GCP privilege escalation scanner      |

## Constraints

- Always comply with cloud provider Acceptable Use Policies
- Never test shared infrastructure (other tenants' resources)
- Avoid DoS testing unless specifically authorized and coordinated
- Cloud metadata endpoints are high-value targets; always test access
- IAM testing requires understanding of the provider's permission model
- Serverless environments have limited persistence opportunities
- Container escapes may affect other tenants; test only in isolated environments
- Log all activities; cloud providers log extensively and may flag your testing
- Credential exposure in cloud environments can lead to rapid lateral movement
