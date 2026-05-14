---
name: username-enumeration-recon
description: >
  Sherlock for cross-platform username search, Namechk, WhatsMyName, Maigret, social media
  presence mapping, correlating usernames across platforms.
  Use when enumerating usernames across platforms or building social media profiles of targets.
---

# Username Enumeration Reconnaissance

## Purpose

Enumerate and correlate usernames across multiple platforms and services to build comprehensive
social media profiles of target individuals. Username reuse is extremely common, and a single
known handle can reveal accounts on hundreds of platforms, exposing personal information,
organizational affiliations, technology preferences, and potential attack vectors for social
engineering.

## Prerequisites

- **Sherlock**: Cross-platform username search across 400+ sites
  - Install: `pip3 install sherlock-project`
- **Maigret**: Advanced username enumeration with 2500+ sites
  - Install: `pip3 install maigret`
- **WhatsMyName**: Username enumeration with web-based and CLI interfaces
  - Install: `git clone https://github.com/WebBreacher/WhatsMyName.git`
- **social-analyzer**: Profile analysis and detection tool
  - Install: `pip3 install social-analyzer`
- **holehe**: Check email registrations on websites
  - Install: `pip3 install holehe`
- **Namechk**: Web-based username availability checker (https://namechk.com)
- **python3**: Required for most tools
- **jq**: For JSON output parsing
- Internet access to query external services

## Core Workflow

### Phase 1 -- Initial Username Discovery

Identify seed usernames from known information about the target.

1. Extract usernames from previously collected email addresses:
   ```bash
   # Given emails like john.smith@target.com
   cat emails.txt | cut -d'@' -f1 | sort -u > seed-usernames.txt
   ```

2. Extract usernames from GitHub commits:
   ```bash
   curl -s "https://api.github.com/search/users?q=TARGET+in:email" \
     | jq -r '.items[].login' >> seed-usernames.txt
   ```

3. Generate username variations from a known name:
   ```bash
   # For "John Smith"
   echo -e "johnsmith\njohn.smith\njohn_smith\njohnsmith1\njsmith\nj.smith\nsmithj\nsmith.john\njohn-smith\njohns" \
     > name-variations.txt
   ```

4. Search social media platforms manually for the target name:
   ```
   - LinkedIn: search "John Smith" at "Target Company"
   - Twitter/X: search full name and note handle
   - GitHub: search by name and email domain
   - Reddit: Google "site:reddit.com John Smith TARGET"
   - Instagram: search full name
   ```

5. Check for usernames in data breaches (passive):
   ```bash
   # Use dehashed.com API or similar breach databases
   curl -s -H "Accept: application/json" \
     "https://api.dehashed.com/search?query=email:john.smith@TARGET.com" \
     -u "email:api_key" | jq -r '.entries[].username' | sort -u
   ```

### Phase 2 -- Cross-Platform Enumeration

Search for each seed username across hundreds of platforms simultaneously.

1. Run Sherlock for cross-platform username search:
   ```bash
   sherlock "targetusername" --output sherlock-results.txt --print-found
   ```

2. Run Sherlock with multiple usernames:
   ```bash
   sherlock "username1" "username2" "username3" \
     --output sherlock-multi.txt --print-found --csv
   ```

3. Run Maigret for extended platform coverage (2500+ sites):
   ```bash
   maigret "targetusername" --all-sites --timeout 15 \
     --json maigret-results.json --reports-dir ./maigret-output/
   ```

4. Run Maigret with multiple usernames and generate report:
   ```bash
   maigret "username1" "username2" --all-sites \
     --html maigret-report.html --json maigret-results.json
   ```

5. Use WhatsMyName for additional coverage:
   ```bash
   cd WhatsMyName
   python3 web_accounts_list_checker.py -u "targetusername" \
     -o whatsmyname-results.json
   ```

6. Run social-analyzer for profile detection and analysis:
   ```bash
   social-analyzer --username "targetusername" --metadata --extract \
     --output social-analyzer-results.json
   ```

7. Check email-based service registrations with holehe:
   ```bash
   holehe target.user@TARGET.com --only-used --csv holehe-results.csv
   ```

### Phase 3 -- Profile Analysis and Correlation

Analyze discovered accounts to extract intelligence and correlate identities.

1. Parse Maigret JSON output for confirmed accounts:
   ```bash
   cat maigret-results.json | jq -r '.[] | select(.status == "Claimed") | .site_name + ": " + .url' \
     > confirmed-accounts.txt
   ```

2. Categorize accounts by platform type:
   ```bash
   # Social media
   grep -iE "(twitter|facebook|instagram|tiktok|snapchat|linkedin|reddit)" \
     confirmed-accounts.txt > social-accounts.txt

   # Development / Technical
   grep -iE "(github|gitlab|bitbucket|stackoverflow|hackernews|npm|pypi|docker)" \
     confirmed-accounts.txt > dev-accounts.txt

   # Gaming
   grep -iE "(steam|xbox|playstation|twitch|discord|epicgames)" \
     confirmed-accounts.txt > gaming-accounts.txt

   # Forums and communities
   grep -iE "(reddit|quora|medium|wordpress|blogger)" \
     confirmed-accounts.txt > forum-accounts.txt
   ```

3. Extract profile metadata from discovered accounts:
   ```bash
   # GitHub profile data
   curl -s "https://api.github.com/users/TARGET_USERNAME" \
     | jq '{login, name, email, bio, company, location, blog, created_at, public_repos}'

   # Twitter/X profile data (requires API access)
   curl -s -H "Authorization: Bearer $TWITTER_BEARER" \
     "https://api.twitter.com/2/users/by/username/TARGET_USERNAME?user.fields=description,created_at,location,public_metrics"
   ```

4. Check for profile photos and compare across platforms:
   ```bash
   # Download profile images for visual comparison
   curl -s "https://api.github.com/users/TARGET_USERNAME" \
     | jq -r '.avatar_url' | xargs wget -O github-avatar.jpg
   ```

5. Analyze GitHub repositories for additional intelligence:
   ```bash
   curl -s "https://api.github.com/users/TARGET_USERNAME/repos?per_page=100" \
     | jq -r '.[] | "\(.name) - \(.description) [\(.language)]"'

   # Extract commit email addresses
   curl -s "https://api.github.com/users/TARGET_USERNAME/events/public" \
     | jq -r '.[] | select(.type=="PushEvent") | .payload.commits[].author.email' \
     | sort -u
   ```

6. Search for the username in paste sites and code repositories:
   ```bash
   # Search GitHub code for username references
   curl -s "https://api.github.com/search/code?q=TARGET_USERNAME" \
     | jq -r '.items[] | "\(.repository.full_name): \(.path)"' | head -20
   ```

### Phase 4 -- Identity Correlation

Link multiple accounts to the same individual through shared attributes.

1. Cross-reference emails found across platforms:
   ```bash
   # Collect all emails from discovered profiles
   cat github-emails.txt breach-emails.txt > all-user-emails.txt
   sort -u all-user-emails.txt
   ```

2. Map username reuse patterns:
   ```bash
   # If target uses "jsmith2023" on Twitter, check variations
   sherlock "jsmith2023" "jsmith23" "j_smith2023" "jsmith_2023" \
     --print-found --csv
   ```

3. Create a correlation matrix of usernames to platforms:
   ```bash
   # Parse all tool outputs into a unified format
   echo "Username,Platform,URL,Status" > correlation-matrix.csv
   cat maigret-results.json | jq -r '.[] | select(.status == "Claimed") | "\(.username),\(.site_name),\(.url),confirmed"' \
     >> correlation-matrix.csv
   ```

4. Timeline analysis of account creation:
   ```bash
   # Note creation dates from each platform to establish identity timelines
   # GitHub: created_at field
   # Twitter: created_at field
   # Reddit: created (Unix timestamp)
   ```

5. Location correlation from geotagged content:
   ```bash
   # Check if location data is consistent across platforms
   # LinkedIn: city/region
   # GitHub: location field
   # Twitter: location field
   # Instagram: geotagged posts
   ```

### Phase 5 -- Reporting and Documentation

Compile findings into an actionable intelligence report.

1. Generate a comprehensive account inventory:
   ```bash
   echo "=== Username Enumeration Report ===" > username-report.txt
   echo "Target: TARGET_USERNAME" >> username-report.txt
   echo "Date: $(date)" >> username-report.txt
   echo "" >> username-report.txt
   echo "Confirmed Accounts: $(wc -l < confirmed-accounts.txt)" >> username-report.txt
   echo "" >> username-report.txt
   cat confirmed-accounts.txt >> username-report.txt
   ```

2. Export Maigret HTML report for visual review:
   ```bash
   maigret "targetusername" --html username-report.html
   ```

3. Summary statistics:
   ```bash
   echo "Social Media: $(wc -l < social-accounts.txt)"
   echo "Developer Platforms: $(wc -l < dev-accounts.txt)"
   echo "Gaming Platforms: $(wc -l < gaming-accounts.txt)"
   echo "Forums: $(wc -l < forum-accounts.txt)"
   echo "Total Unique Platforms: $(wc -l < confirmed-accounts.txt)"
   ```

## Quick Reference

| Task                          | Command / Tool                                      |
|-------------------------------|-----------------------------------------------------|
| Cross-platform username search| `sherlock "username" --print-found`                 |
| Extended platform search      | `maigret "username" --all-sites`                    |
| WhatsMyName check             | `python3 web_accounts_list_checker.py -u "user"`    |
| Social profile analysis       | `social-analyzer --username "user" --metadata`      |
| Email service check           | `holehe user@domain.com --only-used`                |
| GitHub user intel             | `curl api.github.com/users/USERNAME`                |
| Multiple username search      | `sherlock "user1" "user2" "user3" --csv`            |
| Maigret HTML report           | `maigret "user" --html report.html`                 |
| Username from email           | `echo email \| cut -d'@' -f1`                       |
| Breach username lookup        | DeHashed API or h8mail                              |

## Constraints

- Username enumeration tools generate significant HTTP traffic; some platforms may rate-limit.
- False positives occur when a username is common; manual verification is required.
- Platform APIs have varying rate limits; implement appropriate delays.
- Sherlock and Maigret rely on HTTP response analysis and may produce false negatives if
  platforms change their response formats.
- Social media scraping may violate platform terms of service; obtain proper authorization.
- Some platforms require authentication to view profiles; logged-out checks may miss data.
- Correlating accounts to a specific individual requires multiple corroborating data points.
- Do not create fake accounts or profiles to access restricted information.
- Respect privacy laws (GDPR, CCPA) when collecting and storing personal data.
- Document all sources and methods for reproducibility and legal defensibility.
