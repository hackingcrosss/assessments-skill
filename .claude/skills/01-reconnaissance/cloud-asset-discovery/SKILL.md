---
name: cloud-asset-discovery
description: >
  S3 bucket enumeration (lazys3, bucket_finder, cloud_enum), Azure blob/container discovery,
  GCP storage bucket finding, cloud IP range identification, CloudFront/CDN enumeration.
  Use when discovering cloud-hosted assets, storage buckets, or cloud infrastructure.
---

# Cloud Asset Discovery

## Purpose

Cloud asset discovery identifies an organization's cloud infrastructure including storage buckets,
blob containers, virtual machines, serverless functions, and CDN distributions across AWS, Azure,
and GCP. Misconfigured cloud storage is one of the most common sources of data breaches. This skill
covers systematic enumeration of cloud assets, identification of publicly accessible storage,
cloud IP range mapping, and techniques for discovering shadow IT cloud resources that may not be
in the official asset inventory.

## Prerequisites

- **cloud_enum**: `pip install cloud_enum`
- **lazys3**: `git clone https://github.com/nahamsec/lazys3.git`
- **bucket_finder**: `git clone https://github.com/FishermansEnemy/bucket_finder.git`
- **S3Scanner**: `pip install s3scanner`
- **GCPBucketBrute**: `git clone https://github.com/RhinoSecurityLabs/GCPBucketBrute.git`
- **AWSBucketDump**: `git clone https://github.com/jordanpotti/AWSBucketDump.git`
- **MicroBurst** (Azure): PowerShell module for Azure enumeration
- **AWS CLI**: `pip install awscli`
- **Azure CLI**: `pip install azure-cli`
- **gcloud CLI**: Google Cloud SDK
- **curl/wget**: For manual verification
- **Wordlists**: Company name variations, common bucket naming patterns

## Core Workflow

### Phase 1: Cloud IP Range Identification

Determine which cloud providers the target uses and identify their cloud IP ranges.

```bash
# Check if target resolves to cloud IP
dig +short <target-domain>
# Cross-reference with cloud IP ranges

# AWS IP ranges
curl -s https://ip-ranges.amazonaws.com/ip-ranges.json | python3 -m json.tool | head -50

# Check if IP belongs to AWS
curl -s https://ip-ranges.amazonaws.com/ip-ranges.json | \
  python3 -c "import json,sys,ipaddress; d=json.load(sys.stdin); target=ipaddress.ip_address('<target-ip>'); [print(p['region'],p['service']) for p in d['prefixes'] if ipaddress.ip_address(str(target)) in ipaddress.ip_network(p['ip_prefix'])]"

# Azure IP ranges
# Download from https://www.microsoft.com/en-us/download/details.aspx?id=56519

# GCP IP ranges
dig TXT _cloud-netblocks.googleusercontent.com @8.8.8.8

# Identify cloud provider from HTTP headers
curl -sI https://<target-domain>/ | grep -iE "server|x-amz|x-goog|x-ms|x-azure"

# Check for cloud metadata indicators in DNS
dig +short <target-domain> CNAME
# Look for: .amazonaws.com, .azure.com, .googleapis.com, .cloudfront.net

# Shodan search for cloud assets
# shodan search "org:<target-org> cloud"

# Censys search for cloud infrastructure
# censys search "<target-domain> AND cloud"
```

### Phase 2: AWS S3 Bucket Enumeration

Systematically discover S3 buckets associated with the target organization.

```bash
# cloud_enum - multi-cloud enumeration
cloud_enum -k <company-name> -l cloud_enum_results.txt

# cloud_enum with keyword mutations
cloud_enum -k <company-name> -m mutations.txt -l cloud_enum_results.txt

# lazys3 - S3 bucket finder
ruby lazys3.rb <company-name>

# S3Scanner - check bucket permissions
s3scanner scan --buckets-file bucket-list.txt

# S3Scanner dump accessible bucket contents
s3scanner dump --bucket <bucket-name>

# Manual S3 bucket checks
# Check if bucket exists
curl -s -o /dev/null -w "%{http_code}" http://<company-name>.s3.amazonaws.com/
curl -s -o /dev/null -w "%{http_code}" http://s3.amazonaws.com/<company-name>/

# Check bucket listing
curl -s http://<company-name>.s3.amazonaws.com/ | head -50

# AWS CLI bucket enumeration (no creds needed for public)
aws s3 ls s3://<bucket-name>/ --no-sign-request
aws s3 ls s3://<bucket-name>/ --no-sign-request --recursive

# Check bucket ACL
aws s3api get-bucket-acl --bucket <bucket-name> --no-sign-request

# Check bucket policy
aws s3api get-bucket-policy --bucket <bucket-name> --no-sign-request

# Generate bucket name wordlist
cat > bucket-names.txt << 'WORDLIST'
<company>
<company>-dev
<company>-staging
<company>-prod
<company>-backup
<company>-data
<company>-assets
<company>-static
<company>-uploads
<company>-logs
<company>-internal
<company>-test
<company>-private
<company>-public
<company>-media
<company>-images
<company>-docs
<company>-config
<company>-db
<company>-web
WORDLIST

# Brute force S3 buckets from wordlist
while read bucket; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "http://$bucket.s3.amazonaws.com/")
  if [ "$status" != "404" ]; then
    echo "FOUND: $bucket (HTTP $status)"
  fi
done < bucket-names.txt

# AWSBucketDump for discovered buckets
python3 AWSBucketDump.py -l bucket-list.txt -g interesting-keywords.txt
```

### Phase 3: Azure Blob Storage Discovery

Enumerate Azure storage accounts and blob containers.

```bash
# cloud_enum covers Azure automatically
cloud_enum -k <company-name> -l azure_results.txt

# Manual Azure blob storage check
# Storage account format: <account>.blob.core.windows.net
curl -s -o /dev/null -w "%{http_code}" "https://<company>.blob.core.windows.net/"

# List containers (if public listing enabled)
curl -s "https://<company>.blob.core.windows.net/?comp=list"

# Check specific container
curl -s "https://<company>.blob.core.windows.net/<container>?restype=container&comp=list"

# Azure storage account name brute force
for name in <company> <company>dev <company>staging <company>prod <company>backup <company>data; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://${name}.blob.core.windows.net/")
  if [ "$status" != "000" ] && [ "$status" != "404" ]; then
    echo "FOUND: ${name}.blob.core.windows.net (HTTP $status)"
  fi
done

# Check Azure table storage
curl -s "https://<company>.table.core.windows.net/Tables"

# Check Azure queue storage
curl -s "https://<company>.queue.core.windows.net/?comp=list"

# Check Azure file storage
curl -s "https://<company>.file.core.windows.net/?comp=list"

# MicroBurst Azure enumeration (PowerShell)
# Import-Module MicroBurst
# Invoke-EnumerateAzureBlobs -Base <company>
# Invoke-EnumerateAzureSubDomains -Base <company>

# Azure DNS enumeration for cloud services
dig +short <company>.azurewebsites.net
dig +short <company>.database.windows.net
dig +short <company>.vault.azure.net
dig +short <company>.onmicrosoft.com
dig +short <company>.mail.protection.outlook.com
```

### Phase 4: GCP Storage Bucket Discovery

Enumerate Google Cloud Platform storage buckets and resources.

```bash
# GCPBucketBrute
python3 gcpbucketbrute.py -k <company-name> -w wordlist.txt

# Manual GCP bucket check
curl -s -o /dev/null -w "%{http_code}" "https://storage.googleapis.com/<company>/"

# List bucket contents (if public)
curl -s "https://storage.googleapis.com/<company>/"
curl -s "https://storage.googleapis.com/storage/v1/b/<company>/o"

# GCP bucket name brute force
for name in <company> <company>-dev <company>-staging <company>-prod <company>-backup <company>-data; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://storage.googleapis.com/${name}/")
  if [ "$status" != "404" ]; then
    echo "FOUND: ${name} (HTTP $status)"
  fi
done

# Check GCP App Engine
dig +short <company>.appspot.com

# Check GCP Firebase
curl -s "https://<company>.firebaseio.com/.json"
curl -s "https://<company>-default-rtdb.firebaseio.com/.json"

# Firebase security rules check
curl -s "https://<company>.firebaseio.com/.settings/rules.json"

# Check GCP Cloud Functions
curl -s "https://<region>-<project>.cloudfunctions.net/<function-name>"
```

### Phase 5: CDN and CloudFront Enumeration

Discover CDN distributions that may expose origin servers or misconfigurations.

```bash
# Identify CloudFront distributions
dig +short <target-domain> CNAME | grep cloudfront

# Check CloudFront distribution info
curl -sI https://<target-domain>/ | grep -i "x-amz-cf\|x-cache\|via"

# Enumerate CloudFront distributions via S3 origin
# If you find an S3 bucket, check if it's a CloudFront origin
aws cloudfront list-distributions --no-sign-request 2>/dev/null

# Check for CDN-specific headers
curl -sI https://<target-domain>/ | grep -iE "cf-ray|x-cdn|x-fastly|x-akamai|server"

# Azure CDN check
dig +short <target-domain> CNAME | grep "azureedge.net\|trafficmanager.net"

# GCP CDN check
dig +short <target-domain> CNAME | grep "googleapis.com\|googleusercontent.com"

# Fastly CDN check
dig +short <target-domain> CNAME | grep "fastly"
curl -sI https://<target-domain>/ | grep -i "fastly\|x-served-by"

# Enumerate CloudFlare protected domains
# Look for origin IP via DNS history, SecurityTrails, Censys
```

### Phase 6: Cloud Metadata and Misconfiguration Checks

Test for cloud-specific misconfigurations that expose sensitive data.

```bash
# Check for exposed cloud metadata (if you have SSRF)
# AWS metadata
curl -s http://169.254.169.254/latest/meta-data/
curl -s http://169.254.169.254/latest/user-data/

# Azure metadata
curl -s -H "Metadata: true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"

# GCP metadata
curl -s -H "Metadata-Flavor: Google" "http://169.254.169.254/computeMetadata/v1/"

# Check for public snapshots
aws ec2 describe-snapshots --owner-ids <account-id> --no-sign-request 2>/dev/null
aws ec2 describe-images --owners <account-id> --no-sign-request 2>/dev/null

# Check for public RDS snapshots
aws rds describe-db-snapshots --snapshot-type public --no-sign-request 2>/dev/null

# Enumerate public ECR repositories
aws ecr-public describe-repositories --no-sign-request 2>/dev/null

# Check for public Lambda layers
aws lambda list-layers --no-sign-request 2>/dev/null

# Verify S3 bucket encryption status
aws s3api get-bucket-encryption --bucket <bucket-name> --no-sign-request 2>/dev/null
```

### Phase 7: Results Consolidation

```bash
# Consolidate all cloud asset findings
echo "=== Cloud Asset Discovery Report ===" > cloud-assets-report.txt
echo "Target: <company-name>" >> cloud-assets-report.txt
echo "Date: $(date)" >> cloud-assets-report.txt
echo "" >> cloud-assets-report.txt
echo "--- AWS S3 Buckets ---" >> cloud-assets-report.txt
cat s3-findings.txt >> cloud-assets-report.txt 2>/dev/null
echo "" >> cloud-assets-report.txt
echo "--- Azure Storage ---" >> cloud-assets-report.txt
cat azure-findings.txt >> cloud-assets-report.txt 2>/dev/null
echo "" >> cloud-assets-report.txt
echo "--- GCP Buckets ---" >> cloud-assets-report.txt
cat gcp-findings.txt >> cloud-assets-report.txt 2>/dev/null

# Categorize findings by severity
# Critical: Public bucket with sensitive data
# High: Public bucket with listable contents
# Medium: Bucket exists, access denied (confirms naming convention)
# Low: Bucket does not exist (naming convention tested)
```

## Quick Reference

| Task | Command |
|------|---------|
| Multi-cloud enum | `cloud_enum -k <company>` |
| S3 bucket check | `aws s3 ls s3://<bucket>/ --no-sign-request` |
| Azure blob check | `curl https://<acct>.blob.core.windows.net/?comp=list` |
| GCP bucket check | `curl https://storage.googleapis.com/<bucket>/` |
| Firebase check | `curl https://<project>.firebaseio.com/.json` |
| CloudFront detect | `dig +short <domain> CNAME \| grep cloudfront` |
| S3Scanner | `s3scanner scan --buckets-file list.txt` |
| lazys3 | `ruby lazys3.rb <company>` |
| GCP brute force | `python3 gcpbucketbrute.py -k <company>` |
| Cloud IP lookup | `curl -s https://ip-ranges.amazonaws.com/ip-ranges.json` |

## Constraints

- **Authorization scope**: Only enumerate assets belonging to the target organization
- **Rate limiting**: Cloud providers rate-limit enumeration requests; use delays between checks
- **False positives**: Bucket names may belong to other organizations; verify ownership before reporting
- **Regional variation**: Storage buckets exist in specific regions; enumerate all regions
- **Naming conventions**: Organizations use diverse naming patterns; generate comprehensive wordlists
- **Access vs. existence**: A 403 Forbidden confirms existence but not access; still a finding
- **Legal boundaries**: Accessing data in public buckets may still have legal implications; document, do not download
- **Credential exposure risk**: Never use client credentials for enumeration without explicit approval
- **Cloud provider ToS**: Aggressive enumeration may violate cloud provider terms of service
- **Dynamic infrastructure**: Cloud assets are frequently created and destroyed; results are point-in-time
