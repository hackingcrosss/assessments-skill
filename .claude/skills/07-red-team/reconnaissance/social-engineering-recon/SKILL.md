---
name: social-engineering-recon
description: >
  LinkedIn employee mapping, organizational chart building, technology stack from job postings,
  identifying key personnel, harvesting employee photos, building pretexts from OSINT.
  Use when gathering intelligence for social engineering campaigns or building target
  organization profiles.
---

# Social Engineering Reconnaissance

## Purpose

Collect and analyze open-source intelligence to build detailed profiles of target organizations
and their personnel for social engineering assessments. This skill focuses on mapping
organizational structures, identifying key individuals, understanding corporate culture and
technology, and developing credible pretexts from publicly available information. All
techniques use passive collection from public sources.

## Prerequisites

- **theHarvester**: Email and name harvesting
  - Install: `pip3 install theHarvester`
- **LinkedInt** / **linkedin2username**: LinkedIn intelligence tools
  - Install: `pip3 install linkedin2username`
- **Maltego CE**: Visual link analysis (free community edition)
  - Download: https://www.maltego.com/downloads/
- **SpiderFoot**: Automated OSINT collection
  - Install: `pip3 install spiderfoot`
- **Recon-ng**: Web reconnaissance framework
  - Install: `apt install recon-ng`
- **Metagoofil**: Metadata extraction from public documents
  - Install: `pip3 install metagoofil`
- **FOCA**: Document metadata analyzer (Windows)
- **exiftool**: Metadata extraction
  - Install: `apt install libimage-exiftool-perl`
- Web browser with OSINT bookmarks/extensions
- Social media accounts for research (not impersonation)

## Core Workflow

### Phase 1 -- Organizational Structure Mapping

Build a picture of the target organization's hierarchy, departments, and key personnel.

1. Enumerate employees via LinkedIn company page:
   ```bash
   # linkedin2username generates usernames from LinkedIn company data
   linkedin2username -c "Target Company" -n 500 -d TARGET.com \
     -o linkedin-employees.txt
   ```

2. Search LinkedIn for specific departments:
   ```
   Google dorks for LinkedIn:
   site:linkedin.com/in "Target Company" "IT Manager"
   site:linkedin.com/in "Target Company" "Security"
   site:linkedin.com/in "Target Company" "System Administrator"
   site:linkedin.com/in "Target Company" "Help Desk"
   site:linkedin.com/in "Target Company" "Finance"
   site:linkedin.com/in "Target Company" "Executive Assistant"
   ```

3. Use Recon-ng for employee discovery:
   ```bash
   recon-ng
   # Within recon-ng:
   marketplace install recon/companies-contacts/bing_linkedin_cache
   marketplace install recon/profiles-contacts/dev_diver
   modules load recon/companies-contacts/bing_linkedin_cache
   options set SOURCE "Target Company"
   run
   ```

4. Build organizational chart from collected data:
   ```
   Document the following for each identified employee:
   - Full name
   - Job title / role
   - Department
   - Reporting structure (if determinable)
   - LinkedIn URL
   - Email address (known or generated)
   - Location / office
   ```

5. Identify high-value targets for social engineering:
   ```
   Priority categories:
   - Executive assistants (access to executive accounts/calendars)
   - Help desk / IT support (password reset authority)
   - HR department (access to employee data, hiring processes)
   - Finance / accounts payable (wire transfer authority)
   - New employees (less familiar with procedures)
   - Contractors and temporary staff (less security training)
   ```

6. Search for organizational charts in public documents:
   ```bash
   # Google dork for org charts
   # site:TARGET.com filetype:pdf "organizational chart" OR "org chart"
   # site:TARGET.com filetype:pptx "team structure"
   # "TARGET Company" filetype:pdf "org chart" OR "directory"
   ```

### Phase 2 -- Technology Stack Intelligence

Determine the technologies used by the target to craft believable pretexts.

1. Extract technology information from job postings:
   ```
   Search job boards for current and recent postings:
   - LinkedIn Jobs: "Target Company"
   - Indeed: "Target Company"
   - Glassdoor: "Target Company"
   
   Extract mentions of:
   - Operating systems (Windows, Linux, macOS)
   - Email systems (Microsoft 365, Google Workspace, Exchange)
   - VPN solutions (Cisco AnyConnect, GlobalProtect, Pulse Secure)
   - Identity providers (Okta, Azure AD, Ping Identity)
   - Endpoint security (CrowdStrike, Carbon Black, Defender)
   - Helpdesk systems (ServiceNow, Jira, Zendesk)
   - Cloud platforms (AWS, Azure, GCP)
   ```

2. Analyze website technology with Wappalyzer/BuiltWith:
   ```bash
   # BuiltWith API
   curl -s "https://api.builtwith.com/v20/api.json?KEY=$BUILTWITH_KEY&LOOKUP=TARGET.com" \
     | jq '.Results[].Result.Paths[].Technologies[].Name'
   ```

3. Extract metadata from public documents:
   ```bash
   metagoofil -d TARGET.com -t pdf,doc,xls,ppt -l 100 -n 50 -o TARGET-docs/
   ```

4. Analyze extracted document metadata:
   ```bash
   exiftool TARGET-docs/*.pdf | grep -iE "Author|Creator|Producer|Company|Software|Title"
   exiftool TARGET-docs/*.docx | grep -iE "Author|Creator|Company|Application|LastModifiedBy"
   ```

5. Identify internal software from metadata:
   ```bash
   # Aggregate all unique software identifiers from documents
   exiftool TARGET-docs/* | grep -i "creator\|producer\|application" \
     | sort | uniq -c | sort -rn
   ```

6. Search GitHub for organization repositories:
   ```bash
   curl -s "https://api.github.com/orgs/TARGET/repos?per_page=100" \
     | jq -r '.[] | "\(.name) - \(.language) - \(.description)"'
   ```

### Phase 3 -- Corporate Culture and Communication Intelligence

Understand how the organization communicates to make pretexts believable.

1. Analyze corporate website for communication style:
   ```
   Review the following pages:
   - About Us / Our Team
   - Press releases / News
   - Blog posts
   - Careers page (culture descriptions)
   - Social media links
   - Contact information / office locations
   ```

2. Monitor social media accounts:
   ```
   Platforms to review:
   - Twitter/X: @TargetCompany (communication tone, announcements)
   - LinkedIn: company page (posts, employee engagement)
   - Facebook: company page (events, culture posts)
   - Instagram: company account (office photos, events)
   - YouTube: company channel (presentations, webinars)
   ```

3. Search for company presentations and webinars:
   ```bash
   # Google dorks
   # site:slideshare.net "Target Company"
   # site:youtube.com "Target Company" presentation
   # site:speakerdeck.com "Target Company"
   # "TARGET Company" filetype:pptx
   ```

4. Identify corporate events and conferences:
   ```
   - Check company blog for event announcements
   - Search Eventbrite/Meetup for company-hosted events
   - Look for conference speaker lists mentioning employees
   - Note upcoming events for timely pretext development
   ```

5. Gather physical office intelligence:
   ```
   - Google Maps / Street View of office locations
   - Building directory listings
   - Nearby businesses (for delivery pretexts)
   - Office hours and access patterns from reviews
   - Badge/access system visible in photos
   ```

6. Review Glassdoor for internal culture insights:
   ```
   Glassdoor reviews reveal:
   - Management style and hierarchy rigidity
   - Internal tools and systems used
   - Common complaints (useful for pretexts)
   - Interview process details
   - Salary ranges and benefits
   ```

### Phase 4 -- Pretext Development

Synthesize collected intelligence into credible social engineering pretexts.

1. Document pretext components:
   ```
   For each pretext, establish:
   - Persona: Who are you pretending to be?
   - Authority: What gives you credibility?
   - Context: Why are you contacting the target?
   - Urgency: Why does the target need to act now?
   - Familiarity: What insider knowledge do you demonstrate?
   - Ask: What specific action do you need the target to take?
   ```

2. Develop IT support pretexts:
   ```
   Ingredients from recon:
   - Help desk phone number (from website/docs)
   - VPN/email system names (from job postings)
   - IT manager name (from LinkedIn)
   - Recent system changes (from job postings/social media)
   - Internal terminology (from documents/metadata)
   ```

3. Develop vendor/partner pretexts:
   ```
   Ingredients from recon:
   - Known vendor relationships (from press releases/job postings)
   - Vendor contact names (from LinkedIn connections)
   - Recent projects or implementations (from case studies)
   - Procurement processes (from public contracts)
   ```

4. Develop new employee pretexts:
   ```
   Ingredients from recon:
   - Recent hires (from LinkedIn activity)
   - Onboarding processes (from Glassdoor)
   - HR contact names
   - Office locations and department structure
   ```

5. Prepare supporting materials:
   ```bash
   # Create believable caller ID with known company numbers
   # Prepare email templates matching corporate style
   # Set up lookalike domains if in scope
   # Prepare document lures with appropriate metadata

   # Clone corporate email signature style from public emails
   # Match font, color scheme, logo placement
   ```

### Phase 5 -- Intelligence Consolidation

Organize all collected intelligence into an actionable dossier.

1. Create the target profile document:
   ```bash
   echo "=== Social Engineering Intelligence Dossier ===" > se-dossier.txt
   echo "Target: TARGET Organization" >> se-dossier.txt
   echo "Date: $(date)" >> se-dossier.txt
   echo "" >> se-dossier.txt
   echo "## Key Personnel" >> se-dossier.txt
   cat key-personnel.txt >> se-dossier.txt
   echo "" >> se-dossier.txt
   echo "## Technology Stack" >> se-dossier.txt
   cat tech-stack.txt >> se-dossier.txt
   echo "" >> se-dossier.txt
   echo "## Recommended Pretexts" >> se-dossier.txt
   cat pretexts.txt >> se-dossier.txt
   ```

2. Map relationships between employees using Maltego:
   ```
   - Import employee names and email addresses
   - Run LinkedIn transforms
   - Visualize reporting relationships
   - Identify shared connections and groups
   ```

3. Create a target prioritization matrix:
   ```
   Score each potential target on:
   - Access level (what systems/data can they access)
   - Susceptibility indicators (social media activity, role)
   - Approachability (public contact info, active online presence)
   - Value (what can be achieved through this person)
   ```

## Quick Reference

| Task                         | Command / Tool                                       |
|------------------------------|------------------------------------------------------|
| LinkedIn employee enum       | `linkedin2username -c "Company" -d domain.com`       |
| Document metadata extraction | `metagoofil -d DOMAIN -t pdf,doc -l 100`            |
| Metadata analysis            | `exiftool files/* \| grep Author`                    |
| Recon-ng employee search     | `recon/companies-contacts/bing_linkedin_cache`       |
| Technology stack             | BuiltWith API or Wappalyzer                          |
| SpiderFoot full OSINT        | `spiderfoot -s TARGET.com -m all`                    |
| GitHub org repos             | `curl api.github.com/orgs/ORG/repos`                |
| Google dork for org chart    | `site:domain filetype:pdf "org chart"`               |
| Job posting analysis         | LinkedIn Jobs, Indeed, Glassdoor manual review       |
| Physical recon               | Google Maps Street View                              |

## Constraints

- All intelligence gathering must stay within the authorized scope of the engagement.
- Do not create fake social media profiles or impersonate real individuals during recon.
- LinkedIn data collection may violate their terms of service; assess risk with client.
- Glassdoor and job board data may be outdated; verify currency of information.
- Document metadata may contain data from previous organizations, not just the target.
- Employee photos should only be collected if necessary for the engagement and with
  client approval.
- Physical reconnaissance (photographing buildings, tailgating) requires separate authorization.
- Store all personal data securely and delete after the engagement concludes.
- Pretext development should be reviewed with the client before execution.
- Never contact target employees during the reconnaissance phase; that crosses into execution.
- Respect all applicable privacy laws and regulations during data collection.
