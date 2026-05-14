---
name: cloud-iam-enumeration
description: >
  AWS IAM enumeration (enumerate-iam, aws sts get-caller-identity, policy listing),
  Azure AD enumeration (AzureAD module, ROADtools), GCP IAM policy enumeration,
  identifying overprivileged roles. Use when enumerating cloud IAM policies,
  roles, or permissions.
---

# Cloud IAM Enumeration

## Purpose

Enumerate Identity and Access Management (IAM) configurations across major cloud
providers (AWS, Azure, GCP) to discover users, roles, policies, permissions,
and service accounts. Cloud IAM misconfiguration is one of the most common
findings in cloud security assessments, and thorough enumeration reveals
overprivileged accounts, exposed service credentials, policy misconfigurations,
and privilege escalation paths that can lead to full cloud environment compromise.

## Prerequisites

- Valid cloud credentials (access keys, tokens, or session credentials) for at
  least one account in the target environment
- Tools installed: AWS CLI (aws), Azure CLI (az), Google Cloud SDK (gcloud),
  enumerate-iam, Pacu, ScoutSuite, ROADtools, AADInternals, Prowler,
  cloudsplaining, pmapper, python3
- Understanding of cloud IAM models for each provider
- Knowledge of cloud service permissions and resource hierarchies
- Target cloud account/subscription/project identifiers

## Core Workflow

### Phase 1: Credential Validation and Initial Context

Verify credentials and determine the current identity context.

1. AWS - Validate credentials and identify caller:
   ```
   aws sts get-caller-identity
   ```

2. AWS - Identify account alias:
   ```
   aws iam list-account-aliases
   ```

3. Azure - Login and identify current context:
   ```
   az login --service-principal -u <app-id> -p <secret> --tenant <tenant-id>
   az account show
   az ad signed-in-user show
   ```

4. Azure - List subscriptions:
   ```
   az account list --output table
   ```

5. GCP - Authenticate and identify context:
   ```
   gcloud auth activate-service-account --key-file=<key-file.json>
   gcloud config list
   gcloud auth list
   ```

6. GCP - Identify project:
   ```
   gcloud projects list
   gcloud config get-value project
   ```

7. AWS - Quick permission check with enumerate-iam:
   ```
   enumerate-iam --access-key <ACCESS_KEY> --secret-key <SECRET_KEY>
   ```

### Phase 2: AWS IAM Enumeration

Discover and analyze AWS IAM users, roles, policies, and permissions.

1. List all IAM users, groups, and roles:
   ```
   aws iam list-users
   aws iam list-groups
   aws iam list-roles
   aws iam list-policies --scope Local
   ```

2. Get user's policies (attached and inline):
   ```
   aws iam list-attached-user-policies --user-name <username>
   aws iam list-user-policies --user-name <username>
   aws iam get-user-policy --user-name <username> --policy-name <policy-name>
   ```

3. Get policy details and group/role policies:
   ```
   aws iam get-policy-version --policy-arn <policy-arn> --version-id <version>
   aws iam list-attached-group-policies --group-name <groupname>
   aws iam list-attached-role-policies --role-name <rolename>
   ```

4. Enumerate access keys and MFA status:
   ```
   aws iam list-access-keys --user-name <username>
   aws iam list-mfa-devices --user-name <username>
   ```

5. Identify users without MFA via credential report:
   ```
   aws iam generate-credential-report
   aws iam get-credential-report --output text --query Content | base64 -d | \
     awk -F',' '$4 == "true" && $8 == "false" {print $1}'
   ```

### Phase 3: AWS Privilege Escalation Path Discovery

Identify permissions that enable privilege escalation.

1. Use Pacu for automated escalation path discovery:
   ```
   pacu
   > import_keys <profile-name>
   > run iam__enum_permissions
   > run iam__privesc_scan
   ```

2. Check for dangerous IAM permissions:
   ```
   # Permissions that enable privilege escalation:
   # iam:CreatePolicyVersion
   # iam:SetDefaultPolicyVersion
   # iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
   # iam:AttachUserPolicy / iam:AttachGroupPolicy / iam:AttachRolePolicy
   # iam:PutUserPolicy / iam:PutGroupPolicy / iam:PutRolePolicy
   # iam:CreateLoginProfile / iam:UpdateLoginProfile
   # iam:CreateAccessKey
   # sts:AssumeRole (on high-privilege roles)
   # ec2:RunInstances + iam:PassRole
   ```

3. Policy analysis with cloudsplaining:
   ```
   cloudsplaining download --profile <profile>
   cloudsplaining scan --input-file account-authorization-details.json \
     --output results/
   ```

4. pmapper for privilege escalation mapping:
   ```
   pmapper graph create --profile <profile>
   pmapper query 'who can do iam:CreatePolicyVersion'
   pmapper query 'who can do sts:AssumeRole with *'
   pmapper visualize --filetype png
   ```

5. Enumerate assumable roles:
   ```
   aws iam list-roles --query "Roles[].{RoleName:RoleName,TrustPolicy:AssumeRolePolicyDocument}" \
     --output json
   ```

6. Check for cross-account role assumptions:
   ```
   aws iam list-roles --query "Roles[?contains(to_string(AssumeRolePolicyDocument), 'arn:aws:iam::')]"
   ```

### Phase 4: Azure AD/Entra ID Enumeration

Discover and analyze Azure AD users, groups, roles, and applications.

1. List Azure AD users, groups, and applications:
   ```
   az ad user list --output table
   az ad group list --output table
   az ad app list --output table
   az ad sp list --all --output table
   ```

2. Enumerate role assignments and custom roles:
   ```
   az role assignment list --all --output table
   az role definition list --custom-role-only --output table
   az ad group member list --group "Global Administrators" --output table
   ```

3. ROADtools for comprehensive Azure AD enumeration:
   ```
   roadrecon auth -u <username> -p <password>
   roadrecon gather
   roadrecon gui
   ```

4. Enumerate Azure resources and managed identities:
   ```
   az keyvault list --output table
   az storage account list --output table
   az vm list --query "[].{Name:name,Identity:identity}" --output table
   ```

### Phase 5: GCP IAM Enumeration

Discover and analyze GCP IAM bindings, service accounts, and permissions.

1. List IAM policy and service accounts:
   ```
   gcloud projects get-iam-policy <project-id>
   gcloud iam service-accounts list
   gcloud iam service-accounts keys list --iam-account <sa-email>
   ```

2. List custom roles and permissions:
   ```
   gcloud iam roles list --project <project-id>
   gcloud iam roles describe <role-name> --project <project-id>
   ```

3. List organization and folder-level IAM:
   ```
   gcloud organizations get-iam-policy <org-id>
   gcloud resource-manager folders get-iam-policy <folder-id>
   ```

4. Identify overprivileged service accounts:
   ```
   gcloud projects get-iam-policy <project-id> \
     --format=json | python3 -c "
   import json, sys
   data = json.load(sys.stdin)
   for binding in data.get('bindings', []):
     if binding['role'] in ['roles/owner', 'roles/editor']:
       for member in binding['members']:
         if 'serviceAccount' in member:
           print(f'{binding[\"role\"]}: {member}')
   "
   ```

5. Enumerate compute instances and service account impersonation:
   ```
   gcloud compute instances list --format="table(name,serviceAccounts[].email)"
   gcloud iam service-accounts get-iam-policy <sa-email>
   ```

### Phase 6: Cross-Cloud and Comprehensive Analysis

Perform holistic IAM security assessment.

1. ScoutSuite multi-cloud assessment:
   ```
   scout aws --profile <profile>
   scout azure --cli
   scout gcp --project-id <project-id>
   ```

2. Prowler for AWS security assessment:
   ```
   prowler aws -M csv -o /tmp/prowler-results/
   ```

3. Check for publicly exposed resources:
   ```
   aws s3api get-bucket-policy --bucket <bucket-name>
   az storage account list --query "[?allowBlobPublicAccess==true].name"
   gsutil iam get gs://<bucket-name>
   ```

4. Enumerate SSO/federation configurations:
   ```
   aws iam list-saml-providers
   aws iam list-open-id-connect-providers
   ```

## Quick Reference

| Provider | Task                    | Command                                        |
|----------|-------------------------|-------------------------------------------------|
| AWS      | Identify caller         | `aws sts get-caller-identity`                   |
| AWS      | List users              | `aws iam list-users`                            |
| AWS      | List roles              | `aws iam list-roles`                            |
| AWS      | Enum permissions        | `enumerate-iam --access-key AK --secret-key SK` |
| AWS      | Privesc scan            | `pacu > run iam__privesc_scan`                  |
| AWS      | Policy analysis         | `cloudsplaining scan --input-file details.json` |
| Azure    | Current context         | `az account show`                               |
| Azure    | List users              | `az ad user list`                               |
| Azure    | Role assignments        | `az role assignment list --all`                  |
| Azure    | Full AD enum            | `roadrecon gather && roadrecon gui`              |
| GCP      | Project IAM             | `gcloud projects get-iam-policy <project>`       |
| GCP      | Service accounts        | `gcloud iam service-accounts list`              |
| Multi    | ScoutSuite              | `scout <provider>`                              |

## Constraints

- Always operate within the authorized scope of engagement and target cloud
  accounts/subscriptions/projects.
- Cloud API calls are logged (CloudTrail, Azure Activity Log, GCP Audit Logs);
  all enumeration activity will be recorded.
- Automated tools like ScoutSuite, Prowler, and Pacu make many API calls;
  coordinate with the client to avoid triggering security alerts.
- Never modify IAM policies, roles, or permissions during enumeration unless
  explicitly authorized for privilege escalation testing.
- Service account keys and access keys are sensitive credentials; store securely
  and do not expose in reports.
- Cross-account and cross-subscription enumeration may extend into environments
  outside the engagement scope; verify before proceeding.
- Cloud credential rotation may invalidate access during the assessment;
  request long-lived credentials or coordinate access windows.
- Some IAM enumeration requires specific permissions (e.g., iam:ListUsers);
  document permissions denied for completeness.
- Rate limits apply to cloud APIs; implement exponential backoff for large-scale
  enumeration.
- Document all discovered users, roles, overprivileged accounts, exposed
  resources, and privilege escalation paths for the engagement report.
