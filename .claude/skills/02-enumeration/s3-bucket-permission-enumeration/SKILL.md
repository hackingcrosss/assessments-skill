---
name: s3-bucket-permission-enumeration
description: >
  Enumerate and test S3 bucket permissions including ACL analysis, public access block checking,
  bucket policy review, object-level permission testing, and authenticated vs unauthenticated access
  comparison. Use when testing S3 bucket permissions or identifying misconfigured storage access.
---

# S3 Bucket Permission Enumeration

## Purpose

Systematically enumerate and assess Amazon S3 bucket permissions to identify misconfigurations
that could lead to unauthorized data access, data leakage, or privilege escalation. This skill
covers the full spectrum of S3 permission testing from unauthenticated public access through
authenticated cross-account access and fine-grained object-level permissions.

## Prerequisites

- **Tools**: AWS CLI v2 (`aws`), curl, s3scanner, bucket_finder, CloudMapper
- **Access**: Target bucket names or AWS account ID; optionally valid AWS credentials
- **Scope**: Written authorization to test specified S3 buckets or AWS account
- **Configuration**: AWS CLI configured with test profile (`aws configure --profile pentest`)

## Core Workflow

### Phase 1 - Bucket Discovery and Initial Fingerprinting

1. Confirm target bucket exists and identify its region:
   ```bash
   aws s3api head-bucket --bucket TARGET_BUCKET --no-sign-request 2>&1
   curl -sI https://TARGET_BUCKET.s3.amazonaws.com/ | grep -i x-amz-bucket-region
   ```

2. Attempt DNS-based bucket identification:
   ```bash
   dig +short TARGET_BUCKET.s3.amazonaws.com
   nslookup TARGET_BUCKET.s3.amazonaws.com
   ```

3. Test path-style vs virtual-hosted-style access:
   ```bash
   curl -sv https://s3.amazonaws.com/TARGET_BUCKET/ 2>&1 | head -30
   curl -sv https://TARGET_BUCKET.s3.amazonaws.com/ 2>&1 | head -30
   ```

4. Enumerate buckets via known wordlists using s3scanner:
   ```bash
   s3scanner --buckets-file bucket_names.txt scan
   python3 bucket_finder.py --wordlist wordlist.txt --region us-east-1
   ```

### Phase 2 - Unauthenticated Access Testing

1. Test listing without credentials:
   ```bash
   aws s3 ls s3://TARGET_BUCKET/ --no-sign-request
   aws s3 ls s3://TARGET_BUCKET/ --no-sign-request --recursive --human-readable
   ```

2. Test read access to objects without credentials:
   ```bash
   aws s3 cp s3://TARGET_BUCKET/test-file.txt /tmp/test-file.txt --no-sign-request
   curl https://TARGET_BUCKET.s3.amazonaws.com/test-file.txt
   ```

3. Test write access without credentials:
   ```bash
   echo "pentest-marker" > /tmp/pentest-write-test.txt
   aws s3 cp /tmp/pentest-write-test.txt s3://TARGET_BUCKET/pentest-write-test.txt --no-sign-request
   ```

4. Test delete access without credentials:
   ```bash
   aws s3 rm s3://TARGET_BUCKET/pentest-write-test.txt --no-sign-request
   ```

5. Check for directory listing via HTTP:
   ```bash
   curl -s "https://TARGET_BUCKET.s3.amazonaws.com/?list-type=2&max-keys=100"
   curl -s "https://TARGET_BUCKET.s3.amazonaws.com/?prefix=backup&list-type=2"
   ```

### Phase 3 - Bucket ACL Analysis

1. Retrieve bucket ACL (unauthenticated):
   ```bash
   aws s3api get-bucket-acl --bucket TARGET_BUCKET --no-sign-request
   ```

2. Retrieve bucket ACL (authenticated):
   ```bash
   aws s3api get-bucket-acl --bucket TARGET_BUCKET --profile pentest
   ```

3. Check for dangerous ACL grants - look for these principals:
   - `http://acs.amazonaws.com/groups/global/AllUsers` (public access)
   - `http://acs.amazonaws.com/groups/global/AuthenticatedUsers` (any AWS account)
   - Specific account IDs that should not have access

4. Check object-level ACLs on discovered objects:
   ```bash
   aws s3api get-object-acl --bucket TARGET_BUCKET --key OBJECT_KEY --no-sign-request
   aws s3api get-object-acl --bucket TARGET_BUCKET --key OBJECT_KEY --profile pentest
   ```

5. Enumerate object ACLs across multiple objects:
   ```bash
   aws s3api list-objects-v2 --bucket TARGET_BUCKET --profile pentest --query 'Contents[].Key' --output text | \
     tr '\t' '\n' | while read key; do
       echo "=== ACL for: $key ==="
       aws s3api get-object-acl --bucket TARGET_BUCKET --key "$key" --profile pentest 2>&1
     done
   ```

### Phase 4 - Bucket Policy Analysis

1. Retrieve the bucket policy:
   ```bash
   aws s3api get-bucket-policy --bucket TARGET_BUCKET --profile pentest --output text | python3 -m json.tool
   aws s3api get-bucket-policy --bucket TARGET_BUCKET --no-sign-request --output text 2>&1
   ```

2. Check bucket policy status:
   ```bash
   aws s3api get-bucket-policy-status --bucket TARGET_BUCKET --profile pentest
   ```

3. Analyze the policy for dangerous patterns:
   - `"Principal": "*"` with no restrictive conditions
   - `"Effect": "Allow"` with overly broad actions (`s3:*`, `s3:GetObject`)
   - Missing `aws:SecureTransport` condition (allows HTTP access)
   - IP-based conditions that can be bypassed
   - Missing `aws:SourceVpce` conditions for internal buckets

4. Test policy-granted permissions:
   ```bash
   aws s3api put-object --bucket TARGET_BUCKET --key pentest-policy-test.txt \
     --body /tmp/pentest-write-test.txt --profile pentest
   aws s3api delete-object --bucket TARGET_BUCKET --key pentest-policy-test.txt --profile pentest
   ```

### Phase 5 - Public Access Block Assessment

1. Check account-level public access block:
   ```bash
   aws s3control get-public-access-block --account-id ACCOUNT_ID --profile pentest
   ```

2. Check bucket-level public access block:
   ```bash
   aws s3api get-public-access-block --bucket TARGET_BUCKET --profile pentest
   ```

3. Verify each setting:
   - `BlockPublicAcls` - blocks new public ACLs
   - `IgnorePublicAcls` - ignores existing public ACLs
   - `BlockPublicPolicy` - blocks new public bucket policies
   - `RestrictPublicBuckets` - restricts public and cross-account access

4. Check if bucket ownership controls override ACLs:
   ```bash
   aws s3api get-bucket-ownership-controls --bucket TARGET_BUCKET --profile pentest
   ```

### Phase 6 - Authenticated vs Unauthenticated Comparison

1. Compare listing results:
   ```bash
   echo "=== Unauthenticated ===" && aws s3 ls s3://TARGET_BUCKET/ --no-sign-request 2>&1
   echo "=== Authenticated ===" && aws s3 ls s3://TARGET_BUCKET/ --profile pentest 2>&1
   ```

2. Compare object access across different auth states:
   ```bash
   for key in $(aws s3api list-objects-v2 --bucket TARGET_BUCKET --profile pentest \
     --query 'Contents[:10].Key' --output text | tr '\t' '\n'); do
     echo "=== $key ==="
     echo "Unauth:" && aws s3api head-object --bucket TARGET_BUCKET --key "$key" --no-sign-request 2>&1
     echo "Auth:" && aws s3api head-object --bucket TARGET_BUCKET --key "$key" --profile pentest 2>&1
   done
   ```

3. Test cross-account access with different profiles:
   ```bash
   aws s3 ls s3://TARGET_BUCKET/ --profile other-account 2>&1
   ```

### Phase 7 - Advanced Enumeration

1. Check bucket versioning and list object versions:
   ```bash
   aws s3api get-bucket-versioning --bucket TARGET_BUCKET --profile pentest
   aws s3api list-object-versions --bucket TARGET_BUCKET --profile pentest --max-keys 20
   ```

2. Check for server-side encryption configuration:
   ```bash
   aws s3api get-bucket-encryption --bucket TARGET_BUCKET --profile pentest
   ```

3. Check bucket logging and replication:
   ```bash
   aws s3api get-bucket-logging --bucket TARGET_BUCKET --profile pentest
   aws s3api get-bucket-replication --bucket TARGET_BUCKET --profile pentest
   ```

4. Test presigned URL generation and access:
   ```bash
   aws s3 presign s3://TARGET_BUCKET/sensitive-file.txt --expires-in 3600 --profile pentest
   ```

5. Check bucket website configuration:
   ```bash
   aws s3api get-bucket-website --bucket TARGET_BUCKET --profile pentest
   curl -s http://TARGET_BUCKET.s3-website-REGION.amazonaws.com/
   ```

6. Check CORS configuration:
   ```bash
   aws s3api get-bucket-cors --bucket TARGET_BUCKET --profile pentest
   ```

7. Check bucket lifecycle policies for data retention issues:
   ```bash
   aws s3api get-bucket-lifecycle-configuration --bucket TARGET_BUCKET --profile pentest
   ```

## Quick Reference

| Test                        | Command                                                                 |
|-----------------------------|-------------------------------------------------------------------------|
| Bucket exists               | `aws s3api head-bucket --bucket BUCKET --no-sign-request`               |
| List unauthenticated        | `aws s3 ls s3://BUCKET/ --no-sign-request`                              |
| Get bucket ACL              | `aws s3api get-bucket-acl --bucket BUCKET --profile pentest`            |
| Get bucket policy           | `aws s3api get-bucket-policy --bucket BUCKET --profile pentest`         |
| Public access block         | `aws s3api get-public-access-block --bucket BUCKET --profile pentest`   |
| Object ACL                  | `aws s3api get-object-acl --bucket BUCKET --key KEY --profile pentest`  |
| Bucket versioning           | `aws s3api get-bucket-versioning --bucket BUCKET --profile pentest`     |
| Bucket encryption           | `aws s3api get-bucket-encryption --bucket BUCKET --profile pentest`     |
| Website config              | `aws s3api get-bucket-website --bucket BUCKET --profile pentest`        |
| CORS config                 | `aws s3api get-bucket-cors --bucket BUCKET --profile pentest`           |

## Constraints

- Only test buckets explicitly listed in the engagement scope
- Never exfiltrate actual production data; verify access only
- Clean up any test objects uploaded during testing (remove pentest-* files)
- Document all write/delete operations performed during testing
- Respect AWS API rate limits to avoid account throttling
- If testing reveals publicly exposed sensitive data, report immediately to engagement lead
- Do not modify bucket policies, ACLs, or public access blocks unless explicitly authorized
- Use `--no-sign-request` first; only use authenticated access if in scope
- Never store or log AWS credentials in test output files
