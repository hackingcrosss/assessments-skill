---
name: email-harvesting
description: >
  theHarvester for email discovery, Hunter.io API, phonebook.cz, email pattern discovery
  (firstname.lastname@domain), LinkedIn scraping, Clearbit, email verification tools.
  Use when harvesting email addresses for a target organization.
---

# Email Harvesting

## Purpose

Systematically discover and collect email addresses associated with a target organization.
Email addresses serve as usernames for authentication systems, targets for phishing campaigns,
and identifiers for OSINT correlation. This skill covers passive collection from public
sources, API-based harvesting, pattern inference, and email validation techniques.

## Prerequisites

- **theHarvester**: Multi-source email and subdomain harvester
  - Install: `apt install theharvester` or `pip3 install theHarvester`
- **Hunter.io**: Email discovery API
  - API key from https://hunter.io (free tier: 25 searches/month)
- **h8mail**: Email OSINT and breach lookup tool
  - Install: `pip3 install h8mail`
- **Infoga**: Email information gathering
  - Install: `git clone https://github.com/m4ll0k/infoga.git`
- **EmailHarvester**: Simple email harvesting tool
  - Install: `git clone https://github.com/maldevel/EmailHarvester.git`
- **holehe**: Check if an email is registered on various sites
  - Install: `pip3 install holehe`
- **curl/jq**: For API queries
- **smtp-user-enum**: For SMTP verification
- Internet access to query public sources and APIs

## Core Workflow

### Phase 1 -- Passive Email Collection

Harvest email addresses from search engines, public databases, and aggregation services.

1. Run theHarvester across multiple data sources:
   ```bash
   theHarvester -d TARGET.com -b google,bing,yahoo,duckduckgo,baidu \
     -l 500 -f theharvester-results.html
   ```

2. Run theHarvester with additional specialized sources:
   ```bash
   theHarvester -d TARGET.com -b linkedin,twitter,crtsh,dnsdumpster,hackertarget \
     -l 200 -f theharvester-linkedin.html
   ```

3. Query Hunter.io domain search API:
   ```bash
   curl -s "https://api.hunter.io/v2/domain-search?domain=TARGET.com&api_key=$HUNTER_API_KEY" \
     | jq -r '.data.emails[].value' | sort -u > hunter-emails.txt
   ```

4. Extract email pattern from Hunter.io:
   ```bash
   curl -s "https://api.hunter.io/v2/domain-search?domain=TARGET.com&api_key=$HUNTER_API_KEY" \
     | jq -r '.data.pattern'
   ```
   Common patterns: `{first}.{last}`, `{f}{last}`, `{first}{l}`, `{first}_{last}`

5. Query phonebook.cz for indexed emails:
   ```bash
   curl -s "https://phonebook.cz/api/v1/search?query=TARGET.com&type=email" \
     | jq -r '.results[]' | sort -u > phonebook-emails.txt
   ```

6. Search Google for indexed email addresses:
   ```bash
   # Manual Google dorks for email discovery
   # site:TARGET.com "@TARGET.com"
   # "@TARGET.com" filetype:pdf
   # "@TARGET.com" filetype:xlsx
   # "@TARGET.com" filetype:docx
   # "@TARGET.com" site:linkedin.com
   # "@TARGET.com" site:github.com
   ```

7. Search public paste sites:
   ```bash
   curl -s "https://psbdmp.ws/api/search/TARGET.com" | jq -r '.data[].id'
   # Then fetch each paste for email extraction
   ```

8. Search GitHub for leaked email addresses:
   ```bash
   # GitHub search queries
   # "TARGET.com" in:file extension:env
   # "TARGET.com" in:file extension:yml
   # "@TARGET.com" in:file extension:config
   ```

### Phase 2 -- Pattern Discovery and Generation

Determine the organization's email naming convention and generate candidate addresses.

1. Analyze collected emails to determine the pattern:
   ```bash
   cat *-emails.txt | sort -u | head -20
   # Look for: first.last, firstlast, flast, first_last, first-last
   ```

2. Use Hunter.io email finder for specific people:
   ```bash
   curl -s "https://api.hunter.io/v2/email-finder?domain=TARGET.com&first_name=John&last_name=Smith&api_key=$HUNTER_API_KEY" \
     | jq -r '.data.email'
   ```

3. Generate email addresses from known employee names:
   ```bash
   # Given a list of "Firstname Lastname" in employees.txt
   while IFS=' ' read -r first last; do
     first=$(echo "$first" | tr '[:upper:]' '[:lower:]')
     last=$(echo "$last" | tr '[:upper:]' '[:lower:]')
     echo "${first}.${last}@TARGET.com"
     echo "${first:0:1}${last}@TARGET.com"
     echo "${first}${last:0:1}@TARGET.com"
     echo "${first}_${last}@TARGET.com"
     echo "${first}${last}@TARGET.com"
   done < employees.txt > generated-emails.txt
   ```

4. Extract employee names from LinkedIn (manual process):
   ```
   - Search LinkedIn: "company:TARGET" or visit company page
   - Collect employee names from People section
   - Note job titles for targeting prioritization
   - Feed names into email pattern generator above
   ```

5. Use Clearbit for email enrichment:
   ```bash
   curl -s -H "Authorization: Bearer $CLEARBIT_API_KEY" \
     "https://person.clearbit.com/v2/combined/find?email=john.smith@TARGET.com" \
     | jq '.person.fullName, .company.name'
   ```

### Phase 3 -- Email Verification

Validate discovered and generated email addresses to confirm they are active.

1. Verify individual emails via Hunter.io:
   ```bash
   curl -s "https://api.hunter.io/v2/email-verifier?email=user@TARGET.com&api_key=$HUNTER_API_KEY" \
     | jq '.data.status, .data.result'
   ```

2. Batch verify using Hunter.io:
   ```bash
   # Upload CSV via Hunter.io bulk verification API
   curl -X POST -H "Content-Type: application/json" \
     -d '{"emails":["user1@TARGET.com","user2@TARGET.com"]}' \
     "https://api.hunter.io/v2/email-verifier?api_key=$HUNTER_API_KEY"
   ```

3. SMTP verification via VRFY/RCPT TO (active, detectable):
   ```bash
   smtp-user-enum -M VRFY -U emails.txt -t TARGET-MAIL-SERVER
   smtp-user-enum -M RCPT -U emails.txt -t TARGET-MAIL-SERVER -d TARGET.com
   ```

4. Manual SMTP verification with telnet:
   ```bash
   # First find the MX record
   dig +short MX TARGET.com

   # Then connect and verify
   telnet MX-SERVER 25
   HELO test.com
   MAIL FROM:<test@test.com>
   RCPT TO:<user@TARGET.com>
   # 250 = exists, 550 = does not exist
   ```

5. Check if email is registered on common services:
   ```bash
   holehe user@TARGET.com --only-used
   ```

### Phase 4 -- Breach Data Correlation

Check discovered emails against known data breaches for credential exposure.

1. Check emails against Have I Been Pwned API:
   ```bash
   curl -s -H "hibp-api-key: $HIBP_API_KEY" \
     "https://haveibeenpwned.com/api/v3/breachedaccount/user@TARGET.com" \
     | jq '.[].Name'
   ```

2. Use h8mail for breach data correlation:
   ```bash
   h8mail -t user@TARGET.com
   h8mail -t emails.txt --loose
   ```

3. Check paste exposure:
   ```bash
   curl -s -H "hibp-api-key: $HIBP_API_KEY" \
     "https://haveibeenpwned.com/api/v3/pasteaccount/user@TARGET.com" \
     | jq '.[].Source'
   ```

4. Aggregate breach exposure report:
   ```bash
   while read email; do
     echo -n "$email: "
     curl -s -H "hibp-api-key: $HIBP_API_KEY" \
       "https://haveibeenpwned.com/api/v3/breachedaccount/$email" \
       | jq -r '[.[].Name] | join(", ")' 2>/dev/null || echo "clean"
     sleep 2  # Rate limiting
   done < verified-emails.txt > breach-report.txt
   ```

### Phase 5 -- Consolidation and Reporting

Merge all sources and produce a prioritized target list.

1. Merge and deduplicate all harvested emails:
   ```bash
   cat hunter-emails.txt phonebook-emails.txt theharvester-*.txt \
     generated-emails.txt 2>/dev/null | tr '[:upper:]' '[:lower:]' \
     | sort -u > all-emails.txt
   ```

2. Prioritize by role (executives, IT staff, finance):
   ```bash
   grep -iE "(ceo|cto|cfo|ciso|admin|it\.|helpdesk|finance)" all-emails.txt \
     > high-priority-emails.txt
   ```

3. Count total unique addresses per source:
   ```bash
   echo "Hunter.io: $(wc -l < hunter-emails.txt)"
   echo "Phonebook: $(wc -l < phonebook-emails.txt)"
   echo "theHarvester: $(wc -l < theharvester-results.txt)"
   echo "Generated: $(wc -l < generated-emails.txt)"
   echo "Total unique: $(wc -l < all-emails.txt)"
   ```

## Quick Reference

| Task                         | Command / Tool                                        |
|------------------------------|-------------------------------------------------------|
| Multi-source harvest         | `theHarvester -d DOMAIN -b google,bing,linkedin`      |
| Hunter.io domain search      | `curl api.hunter.io/v2/domain-search?domain=DOMAIN`   |
| Email pattern detection      | Hunter.io `pattern` field in domain search             |
| SMTP user verification       | `smtp-user-enum -M VRFY -U emails.txt -t SERVER`      |
| Breach check                 | `h8mail -t email@domain.com`                          |
| HIBP lookup                  | `curl haveibeenpwned.com/api/v3/breachedaccount/EMAIL` |
| Service registration check   | `holehe email@domain.com --only-used`                 |
| Generate from names          | Pattern script: `first.last@domain.com`               |
| Google dork for emails       | `"@TARGET.com" filetype:pdf`                          |
| Phonebook.cz lookup          | `curl phonebook.cz/api/v1/search?query=DOMAIN`       |

## Constraints

- Obtain authorization before conducting email harvesting against target organizations.
- SMTP VRFY/RCPT TO verification is active reconnaissance and may trigger alerts.
- Hunter.io free tier has strict rate limits; plan queries accordingly.
- HIBP API requires a paid subscription for production use.
- LinkedIn scraping may violate terms of service; use with caution and authorization.
- Email verification can be detected by mail servers; space out requests.
- Generated email lists may contain false positives; verify before use in engagements.
- Some organizations use multiple email domains; check for aliases and subsidiaries.
- Respect GDPR and privacy regulations when collecting and storing personal email addresses.
- Never use harvested emails for unauthorized purposes outside the engagement scope.
