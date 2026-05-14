---
name: subdomain-brute-enumeration
description: >
  Perform advanced subdomain brute-forcing using amass, subfinder, massdns, puredns, and
  altdns for permutation scanning, with resolution verification, wildcard filtering, and
  combining passive and active methods. Use when performing thorough subdomain enumeration
  combining multiple techniques.
---

# Subdomain Brute-Force Enumeration

## Purpose

Discover subdomains through aggressive active brute-forcing combined with passive intelligence
gathering, permutation generation, and resolution verification. This skill focuses on
maximizing subdomain coverage by layering multiple tools and techniques while filtering
false positives from wildcard DNS records.

## Prerequisites

- **Tools**: amass, subfinder, massdns, puredns, altdns, shuffledns, dnsgen, gotator, httpx, dnsx
- **Access**: Network connectivity to DNS resolvers; optionally API keys for passive sources
- **Scope**: Written authorization to perform active DNS enumeration against the target domain
- **Configuration**: Resolver lists prepared; API keys configured for amass/subfinder

## Core Workflow

### Phase 1 - Passive Subdomain Collection

1. Subfinder passive enumeration:
   ```bash
   subfinder -d TARGET_DOMAIN -all -o subfinder_results.txt
   subfinder -d TARGET_DOMAIN -all -silent | sort -u
   ```

2. Amass passive enumeration:
   ```bash
   amass enum -passive -d TARGET_DOMAIN -o amass_passive.txt
   amass enum -passive -d TARGET_DOMAIN -src -o amass_passive_src.txt
   ```

3. Certificate Transparency log search:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET_DOMAIN&output=json" | \
     jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > ct_subs.txt
   ```

4. Collect from multiple sources manually:
   ```bash
   # VirusTotal (requires API key)
   curl -s "https://www.virustotal.com/vtapi/v2/domain/report?apikey=API_KEY&domain=TARGET_DOMAIN" | \
     jq -r '.subdomains[]' 2>/dev/null > vt_subs.txt

   # HackerTarget
   curl -s "https://api.hackertarget.com/hostsearch/?q=TARGET_DOMAIN" | \
     awk -F, '{print $1}' > hackertarget_subs.txt

   # AlienVault OTX
   curl -s "https://otx.alienvault.com/api/v1/indicators/domain/TARGET_DOMAIN/passive_dns" | \
     jq -r '.passive_dns[].hostname' 2>/dev/null | sort -u > otx_subs.txt
   ```

5. Merge all passive results:
   ```bash
   cat subfinder_results.txt amass_passive.txt ct_subs.txt \
     hackertarget_subs.txt otx_subs.txt 2>/dev/null | \
     grep "\.TARGET_DOMAIN$" | sort -u > passive_all.txt
   echo "Passive subdomains found: $(wc -l < passive_all.txt)"
   ```

### Phase 2 - Wordlist Preparation and Customization

1. Select and combine wordlists:
   ```bash
   # Standard wordlists
   cat /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
       /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
       /usr/share/amass/wordlists/all.txt 2>/dev/null | sort -u > combined_wordlist.txt
   echo "Combined wordlist size: $(wc -l < combined_wordlist.txt)"
   ```

2. Generate custom wordlist from passive results:
   ```bash
   # Extract subdomain prefixes from passive results
   cat passive_all.txt | sed "s/\.TARGET_DOMAIN$//" | tr '.' '\n' | sort -u > custom_words.txt
   ```

3. Merge custom words into brute-force wordlist:
   ```bash
   cat combined_wordlist.txt custom_words.txt | sort -u > final_wordlist.txt
   ```

4. Generate permutations with altdns:
   ```bash
   altdns -i passive_all.txt -o altdns_permutations.txt -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
   wc -l altdns_permutations.txt
   ```

5. Generate permutations with dnsgen:
   ```bash
   cat passive_all.txt | dnsgen - > dnsgen_permutations.txt
   wc -l dnsgen_permutations.txt
   ```

6. Generate permutations with gotator:
   ```bash
   gotator -sub passive_all.txt -perm /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
     -depth 1 -numbers 3 -md > gotator_permutations.txt
   ```

### Phase 3 - Resolver Preparation and Wildcard Detection

1. Prepare trusted resolver list:
   ```bash
   # Use known reliable public resolvers
   cat > /tmp/resolvers.txt << 'RESOLVERS'
   8.8.8.8
   8.8.4.4
   1.1.1.1
   1.0.0.1
   9.9.9.9
   149.112.112.112
   208.67.222.222
   208.67.220.220
   RESOLVERS
   ```

2. Validate resolvers are responsive:
   ```bash
   dnsx -l /tmp/resolvers.txt -d TARGET_DOMAIN -silent 2>/dev/null | head -5
   # Or manually
   while read resolver; do
     timeout 2 dig A google.com @"$resolver" +short >/dev/null 2>&1 && echo "OK: $resolver" || echo "FAIL: $resolver"
   done < /tmp/resolvers.txt
   ```

3. Detect wildcard DNS:
   ```bash
   wild1=$(dig A "randomnonexistent123.TARGET_DOMAIN" @8.8.8.8 +short)
   wild2=$(dig A "anotherfake456.TARGET_DOMAIN" @8.8.8.8 +short)
   if [ -n "$wild1" ] && [ "$wild1" = "$wild2" ]; then
     echo "WILDCARD DETECTED: $wild1"
     echo "$wild1" > wildcard_ips.txt
   else
     echo "No wildcard DNS detected"
   fi
   ```

4. Use puredns for automatic wildcard handling:
   ```bash
   # puredns automatically handles wildcard filtering
   puredns resolve passive_all.txt --resolvers /tmp/resolvers.txt --write resolved.txt
   ```

### Phase 4 - Active Brute-Force Enumeration

1. Brute-force with puredns (recommended -- handles wildcards):
   ```bash
   puredns bruteforce final_wordlist.txt TARGET_DOMAIN \
     --resolvers /tmp/resolvers.txt \
     --write puredns_brute.txt \
     --wildcard-tests 5
   echo "Puredns results: $(wc -l < puredns_brute.txt)"
   ```

2. Brute-force with shuffledns:
   ```bash
   shuffledns -d TARGET_DOMAIN -w final_wordlist.txt \
     -r /tmp/resolvers.txt -o shuffledns_results.txt
   ```

3. Brute-force with massdns:
   ```bash
   # Prepare input file with full domain names
   awk -v domain="TARGET_DOMAIN" '{print $0"."domain}' final_wordlist.txt > massdns_input.txt
   massdns -r /tmp/resolvers.txt -t A -o S massdns_input.txt -w massdns_output.txt --hashmap-size 100000
   # Parse massdns output
   grep " A " massdns_output.txt | awk '{print $1}' | sed 's/\.$//' | sort -u > massdns_resolved.txt
   ```

4. Amass active enumeration:
   ```bash
   amass enum -active -d TARGET_DOMAIN -o amass_active.txt -brute -w final_wordlist.txt
   ```

5. Filter out wildcard results:
   ```bash
   if [ -f wildcard_ips.txt ]; then
     wild_ip=$(cat wildcard_ips.txt)
     while read sub; do
       ip=$(dig A "$sub" +short | head -1)
       [ "$ip" != "$wild_ip" ] && echo "$sub"
     done < massdns_resolved.txt > filtered_results.txt
   else
     cp massdns_resolved.txt filtered_results.txt
   fi
   ```

### Phase 5 - Permutation-Based Discovery

1. Resolve altdns permutations:
   ```bash
   puredns resolve altdns_permutations.txt \
     --resolvers /tmp/resolvers.txt \
     --write altdns_resolved.txt \
     --wildcard-tests 5
   ```

2. Resolve dnsgen permutations:
   ```bash
   puredns resolve dnsgen_permutations.txt \
     --resolvers /tmp/resolvers.txt \
     --write dnsgen_resolved.txt \
     --wildcard-tests 5
   ```

3. Resolve gotator permutations:
   ```bash
   puredns resolve gotator_permutations.txt \
     --resolvers /tmp/resolvers.txt \
     --write gotator_resolved.txt \
     --wildcard-tests 5
   ```

4. Iterative permutation discovery (use new findings to generate more):
   ```bash
   # Round 2: generate permutations from brute-force results
   cat puredns_brute.txt altdns_resolved.txt dnsgen_resolved.txt | sort -u > round1_all.txt
   cat round1_all.txt | dnsgen - | puredns resolve \
     --resolvers /tmp/resolvers.txt \
     --write round2_results.txt \
     --wildcard-tests 5
   ```

### Phase 6 - Resolution Verification and Consolidation

1. Merge all discovered subdomains:
   ```bash
   cat passive_all.txt puredns_brute.txt shuffledns_results.txt massdns_resolved.txt \
     altdns_resolved.txt dnsgen_resolved.txt gotator_resolved.txt \
     amass_active.txt round2_results.txt 2>/dev/null | sort -u > all_subdomains_raw.txt
   echo "Total raw subdomains: $(wc -l < all_subdomains_raw.txt)"
   ```

2. Verify resolution with dnsx:
   ```bash
   dnsx -l all_subdomains_raw.txt -silent -a -resp -o dnsx_verified.txt
   cat dnsx_verified.txt | awk '{print $1}' | sort -u > verified_subdomains.txt
   echo "Verified resolving subdomains: $(wc -l < verified_subdomains.txt)"
   ```

3. Remove wildcard false positives:
   ```bash
   puredns resolve all_subdomains_raw.txt \
     --resolvers /tmp/resolvers.txt \
     --write final_verified.txt \
     --wildcard-tests 10
   echo "After wildcard filtering: $(wc -l < final_verified.txt)"
   ```

4. Extract unique IP addresses:
   ```bash
   dnsx -l final_verified.txt -silent -a -resp-only | sort -u > resolved_ips.txt
   echo "Unique IPs: $(wc -l < resolved_ips.txt)"
   ```

5. Group subdomains by IP:
   ```bash
   while read sub; do
     ip=$(dig A "$sub" +short | head -1)
     [ -n "$ip" ] && echo "$ip $sub"
   done < final_verified.txt | sort > ip_to_subdomain_map.txt
   ```

### Phase 7 - HTTP Probing and Service Detection

1. Probe for live HTTP/HTTPS services:
   ```bash
   httpx -l final_verified.txt -silent -status-code -title -tech-detect \
     -o httpx_results.txt
   ```

2. Screenshot live web services:
   ```bash
   httpx -l final_verified.txt -silent -screenshot -screenshot-timeout 10 \
     -o httpx_screenshots.txt
   ```

3. Identify interesting services:
   ```bash
   # Filter by status codes
   grep "200\|301\|302\|401\|403" httpx_results.txt > live_web.txt
   # Find admin panels
   grep -iE "admin|login|dashboard|portal|console|manage" httpx_results.txt > admin_panels.txt
   ```

4. Check for subdomain takeover indicators:
   ```bash
   # Check for CNAME records pointing to decommissioned services
   while read sub; do
     cname=$(dig CNAME "$sub" +short)
     if [ -n "$cname" ]; then
       ip=$(dig A "$cname" +short)
       [ -z "$ip" ] && echo "POTENTIAL TAKEOVER: $sub -> $cname (no resolution)"
     fi
   done < final_verified.txt
   ```

5. Generate final enumeration report:
   ```bash
   echo "=== Subdomain Enumeration Summary ==="
   echo "Domain: TARGET_DOMAIN"
   echo "Date: $(date -u)"
   echo "Passive sources: $(wc -l < passive_all.txt)"
   echo "Brute-force found: $(wc -l < puredns_brute.txt 2>/dev/null || echo 0)"
   echo "Permutation found: $(cat altdns_resolved.txt dnsgen_resolved.txt 2>/dev/null | sort -u | wc -l)"
   echo "Total verified: $(wc -l < final_verified.txt)"
   echo "Live HTTP services: $(wc -l < live_web.txt 2>/dev/null || echo 0)"
   echo "Unique IPs: $(wc -l < resolved_ips.txt 2>/dev/null || echo 0)"
   ```

## Quick Reference

| Test                        | Command                                                         |
|-----------------------------|-----------------------------------------------------------------|
| Passive subfinder           | `subfinder -d DOMAIN -all -o results.txt`                       |
| Passive amass               | `amass enum -passive -d DOMAIN -o results.txt`                  |
| CT log search               | `curl -s "https://crt.sh/?q=%25.DOMAIN&output=json"`            |
| Brute-force puredns         | `puredns bruteforce wordlist.txt DOMAIN -r resolvers.txt`       |
| Brute-force massdns         | `massdns -r resolvers.txt -t A input.txt -o S`                  |
| Permutations altdns         | `altdns -i subs.txt -o perms.txt -w words.txt`                  |
| Permutations dnsgen         | `cat subs.txt \| dnsgen -`                                      |
| Wildcard check              | `dig A randomstring.DOMAIN +short`                              |
| Verify resolution           | `dnsx -l subs.txt -silent -a -resp`                             |
| HTTP probe                  | `httpx -l subs.txt -silent -status-code -title`                 |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **subfinder** | Passive subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| **amass** | Comprehensive subdomain enumeration | `go install github.com/owasp-amass/amass/v4/...@master` |
| **puredns** | DNS brute-forcing with wildcard filtering | `go install github.com/d3mondev/puredns/v2@latest` |
| **massdns** | High-performance DNS stub resolver | `apt install massdns` |
| **shuffledns** | massdns wrapper with wildcard filtering | `go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest` |
| **dnsx** | Multi-purpose DNS toolkit | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| **altdns** | Subdomain permutation | `pip3 install py-altdns` |
| **dnsgen** | DNS permutation generator | `pip3 install dnsgen` |
| **alterx** | Customizable subdomain wordlist gen | `go install github.com/projectdiscovery/alterx/cmd/alterx@latest` |
| **gotator** | DNS wordlist via permutations | `go install github.com/Josue87/gotator@latest` |
| **httpx** | HTTP probing and service detection | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Only brute-force subdomains for domains explicitly within the engagement scope
- Respect DNS resolver rate limits; distribute queries across multiple resolvers
- Massdns can generate extremely high query volumes; use appropriate rate limiting
- Do not use discovered subdomains for testing unless they are within the authorized scope
- Wildcard filtering is essential to avoid false positives; always verify results
- Store subdomain lists securely as they reveal target infrastructure
- Monitor for and respect DNS provider abuse thresholds
- Permutation generation can create millions of candidates; manage disk and bandwidth
- Coordinate active enumeration timing to avoid triggering DNS-based alerting
- Do not perform subdomain takeover without separate authorization
