---
name: cloud-storage-bucket-recon
description: >
  S3/GCS/Azure Blob enumeration, bucket naming patterns, misconfigured listing
  permissions, public access detection, bucket policy analysis, and usage of
  cloud_enum/S3Scanner/GCPBucketBrute.
  Use when searching for misconfigured cloud storage buckets associated with a web application.
---

# Cloud Storage Bucket Reconnaissance

## Purpose

Discover and analyze cloud storage buckets (AWS S3, Google Cloud Storage, Azure Blob
Storage) associated with a target organization. Misconfigured storage buckets remain
one of the most common sources of data exposure, leaking sensitive documents, backups,
source code, credentials, and customer data. This skill systematically enumerates
bucket names, tests access permissions, and identifies public exposure risks.

## Prerequisites

- **aws CLI** — S3 interaction (`apt install awscli` or `pip install awscli`)
- **gcloud CLI** — GCS interaction (install via Google Cloud SDK)
- **az CLI** — Azure Blob interaction (install via Microsoft)
- **cloud_enum** — Multi-cloud storage enumeration (`pip install cloud_enum`)
- **S3Scanner** — S3 bucket permission scanner (`pip install s3scanner`)
- **GCPBucketBrute** — GCS bucket brute-forcer (`pip install gcpbucketbrute`)
- **curl** — Direct HTTP access testing
- **dig** — DNS verification of bucket ownership
- Wordlists for bucket name permutation

## Recommended Tools

| Tool | Purpose | Install |
|---|---|---|
| cloud_enum | Multi-cloud bucket enumeration (S3/GCS/Azure) | `pip install cloud_enum` |
| S3Scanner | S3 bucket permission scanning and analysis | `pip install s3scanner` |
| GCPBucketBrute | GCS bucket brute-forcing with auth support | `pip install gcpbucketbrute` |
| aws CLI | Direct S3 interaction and ACL/policy checks | `pip install awscli` |
| gcloud CLI | GCS IAM and bucket operations | Google Cloud SDK |
| az CLI | Azure Blob container listing and access testing | Microsoft installer |

See `/skills/00-tools-reference/SKILL.md` for the full tool index.

## Core Workflow

### Phase 1 — Bucket Name Generation

Build a comprehensive list of candidate bucket names derived from the target's
naming conventions and common patterns.

```bash
ORG="targetcorp"
DOMAIN="targetcorp.com"

# Base name permutations
PREFIXES=("" "dev-" "stg-" "staging-" "prod-" "production-" "test-" "uat-"
  "backup-" "bak-" "data-" "assets-" "static-" "media-" "cdn-"
  "internal-" "private-" "public-" "shared-" "temp-" "tmp-" "logs-"
  "archive-" "old-" "legacy-" "dr-" "ops-")

SUFFIXES=("" "-dev" "-stg" "-staging" "-prod" "-production" "-test" "-uat"
  "-backup" "-bak" "-data" "-assets" "-static" "-media" "-cdn"
  "-internal" "-private" "-public" "-web" "-app" "-api" "-db"
  "-logs" "-archive" "-bucket" "-files" "-uploads" "-images" "-docs")

# Generate candidate names
> bucket_candidates.txt
for prefix in "${PREFIXES[@]}"; do
  for suffix in "${SUFFIXES[@]}"; do
    echo "${prefix}${ORG}${suffix}" >> bucket_candidates.txt
    echo "${prefix}${DOMAIN/./-}${suffix}" >> bucket_candidates.txt
  done
done

# Add region-specific patterns
for region in "us-east-1" "us-west-2" "eu-west-1" "ap-southeast-1"; do
  echo "${ORG}-${region}" >> bucket_candidates.txt
  echo "${region}-${ORG}" >> bucket_candidates.txt
done

# Deduplicate
sort -u bucket_candidates.txt -o bucket_candidates.txt
echo "Generated $(wc -l < bucket_candidates.txt) candidate bucket names"
```

### Phase 2 — Automated Multi-Cloud Enumeration

Use cloud_enum for broad discovery across all three major cloud providers simultaneously.

```bash
# cloud_enum scans S3, GCS, and Azure Blob in one pass
cloud_enum -k "${ORG}" -k "${DOMAIN}" \
  -l cloud_enum_results.txt \
  --disable-azure  # Remove flag to include Azure
  2>&1 | tee cloud_enum_output.txt

# Parse discovered buckets
grep -E "(OPEN|EXISTS)" cloud_enum_results.txt

# Additional keyword-based scan with mutations
cloud_enum -kf bucket_candidates.txt \
  -l cloud_enum_extended.txt \
  2>&1 | tee -a cloud_enum_output.txt
```

### Phase 3 — AWS S3 Bucket Testing

Systematically test discovered and candidate S3 buckets for access misconfigurations.

```bash
# S3Scanner for batch testing
s3scanner --bucket-file bucket_candidates.txt --out-file s3scanner_results.json

# AWS CLI: list bucket contents anonymously
aws s3 ls s3://BUCKET_NAME --no-sign-request

# AWS CLI: check bucket ACL
aws s3api get-bucket-acl --bucket BUCKET_NAME --no-sign-request

# AWS CLI: check bucket policy
aws s3api get-bucket-policy --bucket BUCKET_NAME --no-sign-request

# AWS CLI: test write access (only with authorization)
aws s3 cp testfile.txt s3://BUCKET_NAME/testfile.txt --no-sign-request

# Manual S3 bucket existence and permission checks
test_s3_bucket() {
  local bucket="$1"
  echo "=== Testing s3://${bucket} ==="

  # Check existence via HTTP
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${bucket}.s3.amazonaws.com/")
  echo "  HTTP Status: ${STATUS}"

  # Attempt anonymous listing
  aws s3 ls "s3://${bucket}" --no-sign-request 2>&1 | head -5
  LIST_EXIT=$?

  # Attempt anonymous read of common files
  for file in "index.html" ".env" "backup.sql" "database.sql" "config.yml"; do
    FSTATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${bucket}.s3.amazonaws.com/${file}")
    [[ "$FSTATUS" == "200" ]] && echo "  READABLE: ${file}"
  done

  # Check bucket ACL
  aws s3api get-bucket-acl --bucket "${bucket}" --no-sign-request 2>/dev/null && \
    echo "  ACL: Publicly readable"

  # Check bucket policy
  aws s3api get-bucket-policy --bucket "${bucket}" --no-sign-request 2>/dev/null | \
    jq . && echo "  POLICY: Publicly readable"
}

# Test each discovered bucket
while IFS= read -r bucket; do
  test_s3_bucket "$bucket"
done < <(grep "s3" cloud_enum_results.txt | awk '{print $NF}')
```

### Phase 4 — Google Cloud Storage Testing

Enumerate and test GCS buckets for public access.

```bash
# GCPBucketBrute for authenticated enumeration (uses default creds)
python3 -m gcpbucketbrute -k "${ORG}" -o gcs_results.txt

# GCP CLI: list bucket objects
gsutil ls gs://BUCKET_NAME/

# GCP CLI: check bucket IAM policy
gsutil iam get gs://BUCKET_NAME/

# GCP CLI: test bucket access
gsutil cat gs://BUCKET_NAME/test-file.txt

# Manual GCS testing
test_gcs_bucket() {
  local bucket="$1"
  echo "=== Testing gs://${bucket} ==="

  # Public listing via HTTP API
  RESP=$(curl -sk "https://storage.googleapis.com/storage/v1/b/${bucket}/o?maxResults=10")
  echo "$RESP" | jq -r '.items[]?.name' 2>/dev/null | head -5

  # Direct object access
  LISTING=$(curl -sk "https://storage.googleapis.com/${bucket}/")
  echo "$LISTING" | head -20

  # Check IAM policy
  curl -sk "https://storage.googleapis.com/storage/v1/b/${bucket}/iam" | jq . 2>/dev/null
}

# Test candidates
while IFS= read -r bucket; do
  test_gcs_bucket "$bucket"
done < <(grep -i "gcs\|storage.googleapis" cloud_enum_results.txt | awk '{print $NF}')
```

### Phase 5 — Azure Blob Storage Testing

Enumerate and test Azure Blob containers.

```bash
# Azure Blob container enumeration
test_azure_container() {
  local account="$1"
  local container="$2"
  echo "=== Testing ${account}/${container} ==="

  # Check public blob listing
  RESP=$(curl -sk "https://${account}.blob.core.windows.net/${container}?restype=container&comp=list")
  if echo "$RESP" | grep -q "EnumerationResults"; then
    echo "  PUBLIC LISTING ENABLED"
    echo "$RESP" | grep -oP '<Name>[^<]+</Name>' | head -10
  fi

  # Check account-level storage properties
  curl -sk "https://${account}.blob.core.windows.net/?comp=list" | head -20
}

# Common container names
CONTAINERS=("$web" "public" "data" "backup" "uploads" "images"
  "files" "assets" "static" "media" "logs" "archive" "documents")

for container in "${CONTAINERS[@]}"; do
  test_azure_container "${ORG}" "${container}"
  test_azure_container "${ORG}storage" "${container}"
  test_azure_container "${ORG}data" "${container}"
done

# Azure CLI: list blobs in a container
az storage blob list --account-name "${ORG}" --container-name "public" --output table

# Azure CLI: download a blob
az storage blob download --account-name "${ORG}" --container-name "public" --name "file.txt" --file "file.txt"
```

### Phase 6 — Content Analysis and Sensitive Data Detection

When accessible buckets are found, analyze their contents for sensitive data.

```bash
# List all objects in a publicly accessible S3 bucket
aws s3 ls "s3://DISCOVERED_BUCKET" --no-sign-request --recursive | tee bucket_listing.txt

# Identify sensitive file patterns
grep -iE "\.(sql|bak|backup|dump|tar|gz|zip|env|pem|key|pfx|p12|csv|xlsx|json|xml|conf|config|log|credentials|htpasswd|shadow|passwd)" \
  bucket_listing.txt | tee sensitive_files.txt

# Check for large files (potential database dumps)
awk '{if ($3 > 1048576) print $0}' bucket_listing.txt | sort -k3 -n -r | head -20

# Count and categorize files
echo "Total objects: $(wc -l < bucket_listing.txt)"
echo "Potentially sensitive: $(wc -l < sensitive_files.txt)"
awk -F. '{print $NF}' bucket_listing.txt | sort | uniq -c | sort -rn | head -20
```

### Phase 7 — Reporting and Evidence Collection

Document all findings with evidence for the engagement report.

```bash
# Compile bucket discovery report
cat <<REPORT > bucket_recon_report.txt
=== Cloud Storage Bucket Reconnaissance Report ===
Target Organization: ${ORG}
Scan Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Discovery Summary ---
Candidates tested: $(wc -l < bucket_candidates.txt)
S3 buckets found: $(grep -c "s3" cloud_enum_results.txt 2>/dev/null || echo 0)
GCS buckets found: $(grep -c "gcs\|storage.googleapis" cloud_enum_results.txt 2>/dev/null || echo 0)
Azure containers found: $(grep -c "blob.core" cloud_enum_results.txt 2>/dev/null || echo 0)

--- Publicly Accessible ---
[List buckets with public read/list/write access]

--- Sensitive Files Identified ---
$(cat sensitive_files.txt 2>/dev/null || echo "None")

--- Recommendations ---
- Enable S3 Block Public Access at the account level
- Review and restrict bucket policies and ACLs
- Enable access logging on all storage buckets
- Implement bucket inventory and automated compliance scanning
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| Multi-cloud enum | `cloud_enum -k keyword` |
| S3 batch scan | `s3scanner --bucket-file list.txt` |
| GCS brute-force | `gcpbucketbrute -k keyword` |
| S3 anonymous list | `aws s3 ls s3://bucket --no-sign-request` |
| GCS public list | `curl https://storage.googleapis.com/bucket/` |
| Azure blob list | `curl https://acct.blob.core.windows.net/cont?restype=container&comp=list` |
| S3 ACL check | `aws s3api get-bucket-acl --bucket name --no-sign-request` |
| Content analysis | `grep` for sensitive file extensions |

## Constraints

- Only enumerate buckets for organizations within your authorized scope
- Do not download files from publicly accessible buckets without explicit authorization
- Bucket brute-forcing generates significant DNS and HTTP traffic; rate limit appropriately
- AWS may rate-limit unauthenticated S3 API calls; use credential-based scanning when possible
- False positives occur when bucket names exist but belong to unrelated parties; verify ownership via DNS CNAME or content
- Some buckets may be intentionally public (e.g., static website hosting); distinguish misconfiguration from design
- Azure storage account names are globally unique and 3-24 characters; adjust wordlists accordingly
- Never modify, upload to, or delete from discovered buckets regardless of write permissions
- Report findings immediately if you discover exposed PII or credentials, following your engagement's disclosure protocol
