---
name: screenshot-automation
description: >
  Automated screenshotting with aquatone, gowitness, EyeWitness, webscreenshot, visual recon
  for large attack surfaces, identifying interesting pages/login panels/admin interfaces from screenshots.
  Use when performing visual reconnaissance across many web targets.
---

# Screenshot Automation

## Purpose

Automated screenshotting captures visual representations of web pages across large target sets,
enabling rapid identification of login panels, admin interfaces, default installations, error pages,
and other interesting content that would take hours to review manually. Visual recon is particularly
valuable during the reconnaissance phase of engagements with hundreds or thousands of web assets.
This skill covers tool setup, large-scale screenshot capture, result categorization, and techniques
for identifying high-value targets from screenshot galleries.

## Prerequisites

- **Aquatone**: Download from GitHub releases (`github.com/michenriksen/aquatone`)
- **gowitness**: `go install github.com/sensepost/gowitness@latest`
- **EyeWitness**: `git clone https://github.com/RedSiegeInformationSecurity/EyeWitness.git && cd EyeWitness/Python/setup && ./setup.sh`
- **webscreenshot**: `pip install webscreenshot`
- **Chromium/Chrome**: Required by most screenshot tools as the rendering engine
- **wkhtmltoimage**: `sudo apt install wkhtmltopdf` (alternative renderer)
- **PhantomJS** (legacy): Some older tools require it
- **Target URL list**: Compiled from subdomain enumeration and port scanning
- **Sufficient disk space**: Screenshots can consume significant storage for large target sets

## Core Workflow

### Phase 1: Target List Preparation

Prepare clean URL lists for screenshot tools.

```bash
# Generate URL list from subdomain list
while read sub; do
  echo "http://$sub"
  echo "https://$sub"
done < subdomains.txt > urls-for-screenshots.txt

# Generate URLs from Nmap results (HTTP services)
grep -E "80/open|443/open|8080/open|8443/open|8000/open|8888/open|3000/open|9090/open" \
  nmap-results.gnmap | awk '{print $2}' | while read ip; do
  echo "http://$ip"
  echo "https://$ip"
done > urls-from-nmap.txt

# Combine and deduplicate
cat urls-for-screenshots.txt urls-from-nmap.txt | sort -u > all-urls.txt

# Validate URLs are reachable (pre-filter to save time)
while read url; do
  status=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "$url" 2>/dev/null)
  if [ "$status" != "000" ]; then
    echo "$url"
  fi
done < all-urls.txt > reachable-urls.txt

# Add non-standard ports from service discovery
grep -oP '\d+\.\d+\.\d+\.\d+:\d+' nmap-http-services.txt | while read hostport; do
  echo "http://$hostport"
  echo "https://$hostport"
done >> reachable-urls.txt

# Format for aquatone (expects host:port from pipe)
cat subdomains.txt | while read sub; do
  echo "$sub:80"
  echo "$sub:443"
done > aquatone-targets.txt
```

### Phase 2: Aquatone Screenshot Capture

Aquatone is fast, produces clean HTML reports, and handles large target sets well.

```bash
# Basic aquatone scan from subdomain list
cat subdomains.txt | aquatone -out aquatone-results/

# Aquatone with custom ports
cat subdomains.txt | aquatone -ports 80,443,8080,8443,3000,9090 -out aquatone-results/

# Aquatone with custom port list (large)
cat subdomains.txt | aquatone -ports large -out aquatone-results/

# Aquatone with timeout settings
cat subdomains.txt | aquatone -timeout 15000 -out aquatone-results/

# Aquatone with thread control
cat subdomains.txt | aquatone -threads 5 -out aquatone-results/

# Aquatone with custom screenshot resolution
cat subdomains.txt | aquatone -resolution 1920,1080 -out aquatone-results/

# Aquatone with proxy
cat subdomains.txt | aquatone -proxy http://127.0.0.1:8080 -out aquatone-results/

# Aquatone from Nmap XML
cat nmap-scan.xml | aquatone -nmap -out aquatone-nmap-results/

# View results (open HTML report)
# aquatone-results/aquatone_report.html

# Aquatone output structure:
# aquatone-results/
#   aquatone_report.html   - Main HTML report
#   aquatone_urls.txt      - Discovered URLs
#   aquatone_session.json  - Session data
#   headers/               - Response headers
#   html/                  - Page HTML
#   screenshots/           - PNG screenshots
```

### Phase 3: Gowitness Screenshot Capture

Gowitness provides a web-based gallery interface and SQLite database for results.

```bash
# Gowitness single URL
gowitness single "https://<target-domain>/"

# Gowitness from URL file
gowitness file -f reachable-urls.txt

# Gowitness with custom output directory
gowitness file -f reachable-urls.txt --screenshot-path ./gowitness-screenshots/

# Gowitness with custom timeout
gowitness file -f reachable-urls.txt --timeout 15

# Gowitness with custom resolution
gowitness file -f reachable-urls.txt --resolution-x 1920 --resolution-y 1080

# Gowitness with thread control
gowitness file -f reachable-urls.txt --threads 4

# Gowitness with delay between requests
gowitness file -f reachable-urls.txt --delay 2

# Gowitness scan mode (port scanning + screenshots)
gowitness scan --cidr 10.0.0.0/24 --ports 80,443,8080

# Gowitness Nmap integration
gowitness nmap -f nmap-scan.xml

# Launch gowitness report server
gowitness report serve --address 0.0.0.0:7171

# Gowitness database queries
gowitness report list
gowitness report export --format csv

# Gowitness output structure:
# gowitness.sqlite3      - Results database
# screenshots/           - PNG screenshots
```

### Phase 4: EyeWitness Screenshot Capture

EyeWitness categorizes screenshots and provides detailed HTML reports with headers.

```bash
# EyeWitness from URL file
python3 EyeWitness.py -f reachable-urls.txt --web -d eyewitness-output/

# EyeWitness with timeout
python3 EyeWitness.py -f reachable-urls.txt --web --timeout 15 -d eyewitness-output/

# EyeWitness with custom user agent
python3 EyeWitness.py -f reachable-urls.txt --web --user-agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" -d eyewitness-output/

# EyeWitness with proxy
python3 EyeWitness.py -f reachable-urls.txt --web --proxy-ip 127.0.0.1 --proxy-port 8080 -d eyewitness-output/

# EyeWitness from Nmap XML
python3 EyeWitness.py -x nmap-scan.xml --web -d eyewitness-nmap/

# EyeWitness with thread control
python3 EyeWitness.py -f reachable-urls.txt --web --threads 5 -d eyewitness-output/

# EyeWitness with resolution
python3 EyeWitness.py -f reachable-urls.txt --web --resolution 1920x1080 -d eyewitness-output/

# EyeWitness cycle through all protocols
python3 EyeWitness.py -f reachable-urls.txt --web --prepend-https -d eyewitness-output/

# EyeWitness RDP screenshots
python3 EyeWitness.py -f rdp-targets.txt --rdp -d eyewitness-rdp/

# EyeWitness VNC screenshots
python3 EyeWitness.py -f vnc-targets.txt --vnc -d eyewitness-vnc/

# EyeWitness output structure:
# eyewitness-output/
#   report.html          - Categorized HTML report
#   screens/             - Screenshot images
#   source/              - Page source
```

### Phase 5: Webscreenshot Capture

Lightweight alternative for quick screenshot capture.

```bash
# Basic webscreenshot
webscreenshot -i reachable-urls.txt -o webscreenshot-output/

# Webscreenshot with Chromium renderer
webscreenshot -i reachable-urls.txt -o webscreenshot-output/ -r chromium

# Webscreenshot with timeout
webscreenshot -i reachable-urls.txt -o webscreenshot-output/ --timeout 15

# Webscreenshot with custom resolution
webscreenshot -i reachable-urls.txt -o webscreenshot-output/ -s 1920x1080

# Webscreenshot with proxy
webscreenshot -i reachable-urls.txt -o webscreenshot-output/ -p http://127.0.0.1:8080

# Webscreenshot with multiprocessing
webscreenshot -i reachable-urls.txt -o webscreenshot-output/ -w 5

# Webscreenshot with custom header
webscreenshot -i reachable-urls.txt -o webscreenshot-output/ --header "Authorization: Bearer token"
```

### Phase 6: Result Analysis and Categorization

Review screenshots to identify high-value targets.

```bash
# Find login pages from aquatone results
grep -liE "(login|sign.?in|auth|sso)" aquatone-results/html/*.html | \
  sed 's|html/|screenshots/|;s|\.html$|\.png|'

# Find admin panels
grep -liE "(admin|dashboard|management|control.?panel)" aquatone-results/html/*.html

# Find default installations
grep -liE "(welcome to nginx|apache2.*default|it works|iis.*windows)" aquatone-results/html/*.html

# Find error pages (may reveal technology)
grep -liE "(404|500|error|exception|stack.?trace)" aquatone-results/html/*.html

# Find API documentation
grep -liE "(swagger|openapi|api.?doc|graphql|graphiql)" aquatone-results/html/*.html

# Identify interesting titles from HTML
for f in aquatone-results/html/*.html; do
  title=$(grep -oP '<title>\K[^<]+' "$f" 2>/dev/null | head -1)
  if [ -n "$title" ]; then
    echo "$(basename $f): $title"
  fi
done | sort -t: -k2 | uniq

# Group by HTTP response status
python3 << 'PYEOF'
import json
import collections

with open("aquatone-results/aquatone_session.json") as f:
    session = json.load(f)

status_groups = collections.defaultdict(list)
for url, page in session.get("pages", {}).items():
    status = page.get("status", "unknown")
    status_groups[status].append(url)

for status, urls in sorted(status_groups.items()):
    print(f"\n=== Status {status} ({len(urls)} hosts) ===")
    for url in urls[:10]:
        print(f"  {url}")
    if len(urls) > 10:
        print(f"  ... and {len(urls) - 10} more")
PYEOF

# Find screenshots with similar appearance (manual review)
ls -la aquatone-results/screenshots/ | sort -k5 -n

# Generate summary statistics
echo "=== Screenshot Summary ===" > screenshot-summary.txt
echo "Total screenshots: $(ls aquatone-results/screenshots/*.png 2>/dev/null | wc -l)" >> screenshot-summary.txt
echo "Total URLs: $(wc -l < aquatone-results/aquatone_urls.txt 2>/dev/null)" >> screenshot-summary.txt
echo "Login pages: $(grep -liE 'login|sign.?in' aquatone-results/html/*.html 2>/dev/null | wc -l)" >> screenshot-summary.txt
echo "Admin panels: $(grep -liE 'admin|dashboard' aquatone-results/html/*.html 2>/dev/null | wc -l)" >> screenshot-summary.txt
echo "Default pages: $(grep -liE 'welcome to nginx|apache.*default|it works' aquatone-results/html/*.html 2>/dev/null | wc -l)" >> screenshot-summary.txt
```

### Phase 7: Comparison and Change Detection

Compare screenshots over time to detect changes.

```bash
# Re-run screenshots for comparison
cat subdomains.txt | aquatone -out aquatone-results-day2/

# Compare file sizes to detect changes
diff <(ls -la aquatone-results/screenshots/ | awk '{print $5, $NF}' | sort -k2) \
     <(ls -la aquatone-results-day2/screenshots/ | awk '{print $5, $NF}' | sort -k2)

# Use ImageMagick compare for visual diff
# compare aquatone-results/screenshots/img1.png aquatone-results-day2/screenshots/img1.png diff.png

# Generate change report
echo "=== Screenshot Change Detection ===" > change-report.txt
echo "Baseline: aquatone-results/" >> change-report.txt
echo "Current: aquatone-results-day2/" >> change-report.txt
echo "Date: $(date)" >> change-report.txt
echo "" >> change-report.txt
# Compare URL counts
echo "Baseline URLs: $(wc -l < aquatone-results/aquatone_urls.txt)" >> change-report.txt
echo "Current URLs: $(wc -l < aquatone-results-day2/aquatone_urls.txt)" >> change-report.txt
echo "" >> change-report.txt
echo "New URLs:" >> change-report.txt
diff aquatone-results/aquatone_urls.txt aquatone-results-day2/aquatone_urls.txt | grep "^>" >> change-report.txt
echo "" >> change-report.txt
echo "Removed URLs:" >> change-report.txt
diff aquatone-results/aquatone_urls.txt aquatone-results-day2/aquatone_urls.txt | grep "^<" >> change-report.txt
```

## Quick Reference

| Task | Command |
|------|---------|
| Aquatone scan | `cat subs.txt \| aquatone -out results/` |
| Aquatone custom ports | `cat subs.txt \| aquatone -ports large -out results/` |
| Gowitness file scan | `gowitness file -f urls.txt` |
| Gowitness report | `gowitness report serve --address 0.0.0.0:7171` |
| EyeWitness scan | `python3 EyeWitness.py -f urls.txt --web -d output/` |
| EyeWitness from Nmap | `python3 EyeWitness.py -x scan.xml --web -d output/` |
| Webscreenshot | `webscreenshot -i urls.txt -o output/` |
| Find login pages | `grep -liE "login\|sign.?in" html/*.html` |
| Find admin panels | `grep -liE "admin\|dashboard" html/*.html` |
| Aquatone from Nmap | `cat scan.xml \| aquatone -nmap -out results/` |

## Constraints

- **Rendering engine required**: Most tools need Chrome/Chromium; headless browsers consume significant RAM
- **Speed vs. accuracy**: Fast scanning may miss pages that load slowly; increase timeouts for accuracy
- **JavaScript rendering**: Some pages require full JS execution to render; headless Chrome handles this
- **Authentication walls**: Screenshots of authenticated content require session tokens or cookies
- **Storage requirements**: Large engagements can produce gigabytes of screenshots; plan disk space
- **Rate limiting**: Rapid screenshotting may trigger WAF or rate limiting; adjust thread count
- **False negatives**: Connection timeouts, certificate errors, and redirects may cause missed screenshots
- **Content changes**: Dynamic content means screenshots are point-in-time; document timestamps
- **Privacy considerations**: Screenshots may capture sensitive content visible on pages; handle securely
- **Network bandwidth**: Downloading full page resources for rendering consumes significant bandwidth
