---
name: cloud-metadata-recon
description: >
  Cloud provider fingerprinting from response headers, identifying AWS/Azure/GCP
  hosted targets, cloud-specific default hostnames, IMDS accessibility indicators,
  detecting cloud WAFs and load balancers. Use when identifying cloud-hosted
  targets or fingerprinting cloud infrastructure.
---

# Cloud Metadata Reconnaissance

## Purpose

Identify and fingerprint cloud-hosted infrastructure for a target organization
including the specific cloud provider, services in use, default hostnames,
content delivery networks, web application firewalls, and potential Instance
Metadata Service (IMDS) exposure. Understanding the cloud architecture informs
attack strategies, identifies cloud-specific misconfigurations, and reveals the
target's infrastructure topology without requiring direct access to cloud
management consoles.

## Prerequisites

- **Tools**: curl, dig, nmap, httpx, nuclei, whatweb, wappalyzer, jq, whois,
  censys, shodan
- **Access**: Internet connectivity, DNS resolution capability
- **Knowledge**: AWS, Azure, GCP, and other cloud provider service architectures
- **Scope**: Written authorization covering cloud infrastructure reconnaissance

## Core Workflow

### Phase 1 - Cloud Provider Identification

Determine which cloud provider(s) host the target's infrastructure.

```bash
# Resolve target to IP and check ASN
TARGET_IP=$(dig +short ${TARGET_DOMAIN} | head -1)
whois -h whois.cymru.com " -v ${TARGET_IP}" 2>/dev/null

# Common cloud ASN identifiers
# AWS: AS16509 (Amazon), AS14618 (Amazon)
# Azure: AS8075 (Microsoft)
# GCP: AS15169 (Google), AS396982 (Google Cloud)
# Cloudflare: AS13335
# DigitalOcean: AS14061
# Oracle Cloud: AS31898

# Check IP ranges against cloud provider published ranges
# AWS IP ranges
curl -s "https://ip-ranges.amazonaws.com/ip-ranges.json" | \
  jq --arg ip "${TARGET_IP}" '.prefixes[] | select(.ip_prefix as $p | $ip | startswith(($p | split("/")[0] | split(".")[0:3] | join("."))))'

# Azure IP ranges (download service tags)
curl -s "https://www.microsoft.com/en-us/download/details.aspx?id=56519" -o /dev/null
# Use downloaded JSON to match IPs

# GCP IP ranges
dig TXT _cloud-netblocks.googleusercontent.com +short

# Reverse DNS lookup for cloud provider patterns
dig -x ${TARGET_IP} +short
# AWS: *.amazonaws.com, *.compute.amazonaws.com
# Azure: *.cloudapp.azure.com, *.azurewebsites.net
# GCP: *.googleusercontent.com, *.bc.googleusercontent.com

# Check multiple target subdomains for provider diversity
for sub in www api app mail cdn static dev staging; do
  ip=$(dig +short ${sub}.${TARGET_DOMAIN} | head -1)
  if [ -n "$ip" ]; then
    asn=$(whois -h whois.cymru.com " -v ${ip}" 2>/dev/null | tail -1 | awk -F'|' '{print $3}')
    echo "${sub}.${TARGET_DOMAIN} -> ${ip} (${asn})"
  fi
done
```

### Phase 2 - Cloud-Specific Hostname and Service Discovery

Identify cloud services through default hostnames and CNAME records.

```bash
# Check for AWS services via CNAME records
dig CNAME ${TARGET_DOMAIN} +short
dig CNAME www.${TARGET_DOMAIN} +short

# Service patterns: AWS (s3, cloudfront, elb, execute-api, elasticbeanstalk)
# Azure (azurewebsites, blob.core.windows, azureedge, azurefd, trafficmanager)
# GCP (googleapis, appspot, run.app, cloudfunctions, firebaseapp, web.app)

# Enumerate cloud service CNAMEs for the target
for sub in $(cat subdomains.txt); do
  cname=$(dig CNAME ${sub} +short 2>/dev/null)
  if [ -n "$cname" ]; then
    echo "${sub} -> ${cname}" | grep -iE "(amazonaws|azure|google|cloudflare|fastly|akamai|cloudfront)"
  fi
done

# Check for S3 bucket patterns
for prefix in ${TARGET_ORG} ${TARGET_ORG}-dev ${TARGET_ORG}-staging ${TARGET_ORG}-prod \
  ${TARGET_ORG}-backup ${TARGET_ORG}-assets ${TARGET_ORG}-static ${TARGET_ORG}-data; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://${prefix}.s3.amazonaws.com/")
  if [ "$code" != "404" ]; then
    echo "[+] S3 bucket exists: ${prefix} (HTTP ${code})"
  fi
done

# Check for Azure Blob Storage
for prefix in ${TARGET_ORG} ${TARGET_ORG}dev ${TARGET_ORG}staging ${TARGET_ORG}prod; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://${prefix}.blob.core.windows.net/")
  if [ "$code" != "400" ] && [ "$code" != "000" ]; then
    echo "[+] Azure Blob exists: ${prefix} (HTTP ${code})"
  fi
done

# Check for GCP Storage buckets
for prefix in ${TARGET_ORG} ${TARGET_ORG}-dev ${TARGET_ORG}-staging ${TARGET_ORG}-prod; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://storage.googleapis.com/${prefix}/")
  if [ "$code" != "404" ]; then
    echo "[+] GCS bucket exists: ${prefix} (HTTP ${code})"
  fi
done
```

### Phase 3 - HTTP Response Header Analysis

Fingerprint cloud services from HTTP response headers and behavior.

```bash
# Capture all response headers
curl -sIk "https://${TARGET_DOMAIN}" -o headers.txt
cat headers.txt

# AWS CloudFront indicators
grep -i "x-amz-\|x-amzn-\|x-cache.*cloudfront\|via.*cloudfront\|server.*AmazonS3\|server.*cloudfront" headers.txt

# AWS API Gateway indicators
grep -i "x-amzn-requestid\|x-amz-apigw-id\|x-amzn-trace-id" headers.txt

# AWS ELB indicators
grep -i "x-amzn-elb\|x-amz-id-2\|x-amz-request-id" headers.txt

# Azure indicators
grep -i "x-ms-\|x-azure-\|x-powered-by.*ASP\.NET\|arr-disable-session-affinity" headers.txt

# GCP indicators
grep -i "x-goog-\|x-cloud-trace-context\|x-gfe-\|via.*google\|server.*gws" headers.txt

# Cloudflare indicators
grep -i "cf-ray\|cf-cache-status\|server.*cloudflare\|cf-request-id" headers.txt

# Akamai indicators
grep -i "x-akamai-\|x-true-cache-key\|server.*AkamaiGHost" headers.txt

# Fastly indicators
grep -i "x-served-by\|x-cache.*fastly\|x-fastly-\|via.*varnish" headers.txt

# Scan multiple endpoints for comprehensive header collection
httpx -l urls.txt -title -tech-detect -status-code -response-header -o httpx-headers.txt

# Automated cloud detection with whatweb
whatweb -v "https://${TARGET_DOMAIN}" 2>/dev/null | grep -iE "(cloud|aws|azure|gcp|cdn|waf)"
```

### Phase 4 - Cloud WAF and Load Balancer Detection

Identify cloud-based web application firewalls and load balancers.

```bash
# WAF detection with wafw00f
wafw00f "https://${TARGET_DOMAIN}"

# Nmap WAF detection
nmap -p 443 --script http-waf-detect,http-waf-fingerprint ${TARGET_DOMAIN}

# Nuclei WAF detection
nuclei -u "https://${TARGET_DOMAIN}" -tags waf -o waf-detection.txt

# AWS WAF indicators
curl -sk "https://${TARGET_DOMAIN}/<script>alert(1)</script>" -D - -o /dev/null | \
  grep -i "x-amzn-waf\|aws-waf"

# Azure WAF / Front Door indicators
curl -sk "https://${TARGET_DOMAIN}/etc/passwd" -D - -o /dev/null | \
  grep -i "x-azure-ref\|x-ms-forbidden"

# Cloudflare WAF indicators
curl -sk "https://${TARGET_DOMAIN}/?id=1' OR '1'='1" -D - -o /dev/null | \
  grep -i "cf-ray\|cloudflare"

# Akamai WAF (Kona Site Defender)
curl -sk "https://${TARGET_DOMAIN}/cgi-bin/../../etc/passwd" -D - -o /dev/null | \
  grep -i "reference.*#[0-9]\|akamai"

# Load balancer detection via multiple requests
for i in $(seq 1 10); do
  curl -sIk "https://${TARGET_DOMAIN}" | grep -i "server:\|x-served-by:\|x-backend"
done | sort | uniq -c

# Detect load balancer via TTL analysis
for i in $(seq 1 5); do
  dig ${TARGET_DOMAIN} A +short
  sleep 2
done | sort | uniq -c
# Multiple IPs = load balanced

# Check for ELB health check endpoints
curl -sk "https://${TARGET_DOMAIN}/health" -o /dev/null -w "%{http_code}"
curl -sk "https://${TARGET_DOMAIN}/healthcheck" -o /dev/null -w "%{http_code}"
curl -sk "https://${TARGET_DOMAIN}/status" -o /dev/null -w "%{http_code}"
```

### Phase 5 - IMDS and Cloud Metadata Exposure Indicators

Identify potential Instance Metadata Service exposure through external testing.

```bash
# Check for SSRF-friendly endpoints that might access IMDS
# (These tests are from external perspective - looking for indicators)

# Look for proxy or redirect endpoints that could reach IMDS
for path in /proxy /redirect /fetch /url /link /goto /out /forward; do
  code=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET_DOMAIN}${path}?url=http://169.254.169.254/")
  if [ "$code" != "404" ] && [ "$code" != "000" ]; then
    echo "[!] Potential SSRF endpoint: ${path} (HTTP ${code})"
  fi
done

# Check for IMDSv1 vs IMDSv2 indicators in public-facing services
# If SSRF is found later, IMDSv1 is exploitable without token
# IMDSv2 requires PUT request for token first

# AWS metadata endpoints to test (via SSRF if found)
# http://169.254.169.254/latest/meta-data/
# http://169.254.169.254/latest/meta-data/iam/security-credentials/
# http://169.254.169.254/latest/user-data

# Azure metadata endpoints
# http://169.254.169.254/metadata/instance?api-version=2021-02-01
# Header required: Metadata: true

# GCP metadata endpoints
# http://metadata.google.internal/computeMetadata/v1/
# Header required: Metadata-Flavor: Google

# Check for cloud metadata in error messages
curl -sk "https://${TARGET_DOMAIN}/nonexistent-path-12345" | \
  grep -iE "(ec2|instance-id|ami-|i-[0-9a-f]{8,17}|compute\.googleapis|azure)"

# Search JavaScript files and static resources for cloud references
curl -sk "https://${TARGET_DOMAIN}/robots.txt" | grep -iE "(s3|blob|storage|bucket)"
curl -sk "https://${TARGET_DOMAIN}/sitemap.xml" | grep -iE "(amazonaws|azure|googleapis)"
```

### Phase 6 - Cloud Storage Enumeration

Discover and assess cloud storage buckets and containers.

```bash
# Comprehensive S3 bucket enumeration
# Use cloud_enum for automated discovery
cloud_enum -k "${TARGET_ORG}" -l cloud-enum-results.txt

# S3 bucket permission checks
for bucket in $(cat discovered-buckets.txt); do
  echo "=== ${bucket} ==="
  # Check for public listing
  curl -s "https://${bucket}.s3.amazonaws.com/" | grep -c "<Contents>"
  # Check for public read
  curl -s -o /dev/null -w "%{http_code}" "https://${bucket}.s3.amazonaws.com/"
  # Check for authenticated listing (if AWS creds available)
  # aws s3 ls "s3://${bucket}" --no-sign-request 2>&1 | head -5
done

# Azure Blob container enumeration
for container in data backup logs files assets static uploads; do
  code=$(curl -s -o /dev/null -w "%{http_code}" \
    "https://${TARGET_ORG}.blob.core.windows.net/${container}?restype=container&comp=list")
  if [ "$code" = "200" ]; then
    echo "[+] Public Azure container: ${TARGET_ORG}/${container}"
  fi
done

# GCS bucket enumeration
for bucket in $(cat gcs-wordlist.txt); do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://storage.googleapis.com/${bucket}/")
  if [ "$code" = "200" ]; then
    echo "[+] Public GCS bucket: ${bucket}"
  fi
done

# Check for directory listing in cloud storage
curl -s "https://${TARGET_ORG}.s3.amazonaws.com/" | xmllint --format - 2>/dev/null | head -30

# Nuclei scan for cloud storage misconfigurations
nuclei -u "https://${TARGET_DOMAIN}" -tags cloud,s3,azure,gcp -o cloud-nuclei.txt
```

### Phase 7 - Cloud Service Enumeration and Mapping

Build a comprehensive map of cloud services in use by the target.

```bash
# Check for exposed cloud platform services
for svc in "${TARGET_ORG}.elasticbeanstalk.com" \
  "${TARGET_ORG}.execute-api.us-east-1.amazonaws.com" \
  "${TARGET_ORG}.azurewebsites.net" \
  "${TARGET_ORG}.appspot.com" \
  "${TARGET_ORG}.firebaseio.com/.json" \
  "${TARGET_ORG}.web.app"; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://${svc}" 2>/dev/null)
  [ "$code" != "000" ] && [ "$code" != "404" ] && echo "[+] ${svc} (HTTP ${code})"
done

# Enumerate AWS regions with S3 bucket presence
for region in us-east-1 us-west-2 eu-west-1 eu-central-1 ap-southeast-1; do
  code=$(curl -s -o /dev/null -w "%{http_code}" \
    "https://${TARGET_ORG}.s3.${region}.amazonaws.com/" 2>/dev/null)
  [ "$code" != "000" ] && [ "$code" != "404" ] && echo "[+] AWS region: ${region} (HTTP ${code})"
done
```

## Quick Reference

| Cloud Provider | ASN(s)              | Common Hostname Patterns               |
|----------------|---------------------|----------------------------------------|
| AWS            | AS16509, AS14618    | `*.amazonaws.com`, `*.cloudfront.net`  |
| Azure          | AS8075              | `*.azurewebsites.net`, `*.azure.com`   |
| GCP            | AS15169, AS396982   | `*.googleapis.com`, `*.appspot.com`    |
| Cloudflare     | AS13335             | `*.cloudflare.com`                     |
| DigitalOcean   | AS14061             | `*.digitaloceanspaces.com`             |
| Oracle Cloud   | AS31898             | `*.oraclecloud.com`                    |

| Header                    | Indicates                     |
|---------------------------|-------------------------------|
| `x-amz-*`                | AWS service                   |
| `x-amzn-requestid`       | AWS API Gateway / ALB         |
| `cf-ray`                 | Cloudflare                    |
| `x-ms-*`                 | Azure service                 |
| `x-goog-*`               | GCP service                   |
| `x-cache: Hit from cloudfront` | AWS CloudFront          |
| `x-azure-ref`            | Azure Front Door              |
| `x-cloud-trace-context`  | GCP load balancer             |

## Constraints

- Only enumerate cloud resources belonging to the target organization
- Do not attempt to access cloud management consoles without authorization
- Bucket enumeration may trigger cloud provider security alerts; stay within scope
- IMDS testing requires an SSRF vulnerability; do not fabricate SSRF for this purpose
- Do not exfiltrate data from publicly accessible storage buckets beyond verification
- Report public cloud storage exposure as a critical finding immediately
- Cloud WAF bypass techniques should only be used for authorized testing
- Document all discovered cloud infrastructure for the client's asset inventory
- Respect cloud provider terms of service during enumeration activities
