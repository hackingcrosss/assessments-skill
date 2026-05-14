---
name: saas-tenant-discovery
description: >
  SaaS application enumeration (Slack, Teams, Jira, Confluence, Salesforce),
  tenant identification, SSO provider discovery, OAuth application enumeration,
  third-party integration mapping. Use when discovering SaaS applications used
  by a target organization or identifying third-party integrations.
---

# SaaS Tenant Discovery

## Purpose

Identify Software-as-a-Service (SaaS) applications used by a target organization
and discover their tenant configurations, SSO providers, OAuth integrations, and
third-party service connections. SaaS applications expand the attack surface
significantly, as misconfigured tenants, exposed APIs, and weak SSO implementations
can provide unauthorized access to sensitive organizational data without
compromising the target's own infrastructure.

## Prerequisites

- **Tools**: curl, dig, httpx, nuclei, subfinder, waybackurls, gau, jq,
  theHarvester, LinkedIn OSINT, DNS enumeration tools
- **Access**: Internet connectivity, web browser, DNS resolution
- **Knowledge**: Common SaaS platforms and their URL/DNS patterns
- **Scope**: Written authorization covering SaaS and third-party service enumeration

## Core Workflow

### Phase 1 - SaaS Platform DNS Enumeration

Discover SaaS tenants through DNS records, CNAMEs, and service-specific subdomains.

```bash
# Check for common SaaS CNAME patterns
for sub in $(cat subdomains.txt); do
  cname=$(dig CNAME ${sub} +short 2>/dev/null)
  if [ -n "$cname" ]; then
    echo "${sub} -> ${cname}"
  fi
done | grep -iE "(atlassian|slack|salesforce|zendesk|freshdesk|hubspot|intercom|drift)"

# Atlassian (Jira, Confluence, Bitbucket)
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.atlassian.net"
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.atlassian.net/wiki"
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.atlassian.net/jira"
curl -s "https://${TARGET_ORG}.atlassian.net/rest/api/2/serverInfo" 2>/dev/null | jq .

# Slack workspace discovery
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.slack.com"
# Check for Slack workspace existence via signup page
curl -s "https://${TARGET_ORG}.slack.com" | grep -oP 'data-team-name="\K[^"]*'

# Microsoft 365 / Teams tenant discovery
curl -s "https://login.microsoftonline.com/${TARGET_DOMAIN}/.well-known/openid-configuration" | jq .
# Check for tenant existence
curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=user@${TARGET_DOMAIN}&json=1" | jq .

# Salesforce tenant discovery
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.my.salesforce.com"
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.lightning.force.com"

# ServiceNow tenant
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.service-now.com"

# Zendesk tenant
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.zendesk.com"

# HubSpot
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.hubspot.com"

# Freshdesk/Freshservice
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.freshdesk.com"
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.freshservice.com"
```

### Phase 2 - Comprehensive SaaS Tenant Probing

Systematically check for the target organization's presence across major SaaS platforms.

```bash
# Generate tenant name variations
ORG_VARIANTS=("${TARGET_ORG}" "${TARGET_ORG}inc" "${TARGET_ORG}-inc" "${TARGET_ORG}corp" \
  "${TARGET_ORG}hq" "${TARGET_ORG}io" "${TARGET_ORG}app" "${TARGET_ORG}team")

# Probe collaboration and DevOps platforms for each variant
SAAS_URLS=(
  "slack.com" "sharepoint.com" "atlassian.net" "monday.com"
  "freshdesk.com" "freshservice.com"
)
PATH_URLS=(
  "trello.com" "notion.so" "gitlab.com" "github.com"
  "circleci.com/gh" "travis-ci.com" "hub.docker.com/u"
)

for org in "${ORG_VARIANTS[@]}"; do
  for svc in "${SAAS_URLS[@]}"; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://${org}.${svc}")
    [ "$code" != "404" ] && [ "$code" != "000" ] && echo "[+] ${svc}: ${org} (${code})"
  done
  for svc in "${PATH_URLS[@]}"; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://${svc}/${org}")
    [ "$code" != "404" ] && [ "$code" != "000" ] && echo "[+] ${svc}/${org} (${code})"
  done
done
```

### Phase 3 - SSO Provider Discovery

Identify Single Sign-On providers and authentication mechanisms in use.

```bash
# Microsoft Azure AD / Entra ID detection
curl -s "https://login.microsoftonline.com/${TARGET_DOMAIN}/.well-known/openid-configuration" | \
  jq '{issuer, authorization_endpoint, token_endpoint}'

# Check Azure AD tenant ID
curl -s "https://login.microsoftonline.com/${TARGET_DOMAIN}/v2.0/.well-known/openid-configuration" | \
  jq '.issuer' | grep -oP '[a-f0-9-]{36}'

# Azure AD user realm check (reveals federation status)
curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=user@${TARGET_DOMAIN}&json=1" | jq .
# NameSpaceType: "Managed" = cloud-only, "Federated" = federated with on-prem

# If federated, discover the ADFS server
curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=user@${TARGET_DOMAIN}&json=1" | \
  jq '.AuthURL'

# Okta tenant detection
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.okta.com"
curl -s "https://${TARGET_ORG}.okta.com/.well-known/openid-configuration" 2>/dev/null | jq .

# OneLogin detection
curl -s -o /dev/null -w "%{http_code}" "https://${TARGET_ORG}.onelogin.com"

# Ping Identity detection
curl -s -o /dev/null -w "%{http_code}" "https://sso.connect.pingidentity.com/${TARGET_ORG}"

# Auth0 tenant detection
curl -s "https://${TARGET_ORG}.auth0.com/.well-known/openid-configuration" 2>/dev/null | jq .
curl -s "https://${TARGET_ORG}.us.auth0.com/.well-known/openid-configuration" 2>/dev/null | jq .

# Google Workspace SSO detection
dig TXT ${TARGET_DOMAIN} +short | grep "google-site-verification"
curl -s "https://accounts.google.com/o/saml2/idp?idpid=${TARGET_ORG}" -o /dev/null -w "%{http_code}"

# SAML metadata discovery
for path in /saml/metadata /FederationMetadata/2007-06/FederationMetadata.xml \
  /simplesaml/saml2/idp/metadata.php /auth/realms/${TARGET_ORG}/protocol/saml/descriptor; do
  code=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET_DOMAIN}${path}")
  if [ "$code" = "200" ]; then
    echo "[+] SAML metadata found: ${path}"
    curl -sk "https://${TARGET_DOMAIN}${path}" -o saml-metadata.xml
  fi
done
```

### Phase 4 - OAuth Application Enumeration

Discover OAuth applications and API integrations.

```bash
# Enumerate OAuth authorization endpoints
# Check for OAuth redirect patterns in JavaScript files
gau ${TARGET_DOMAIN} | grep -iE "oauth|authorize|callback|redirect_uri|client_id" | sort -u

# Search Wayback Machine for OAuth endpoints
waybackurls ${TARGET_DOMAIN} | grep -iE "oauth|authorize|callback|client_id" | sort -u

# Check for exposed OAuth client IDs in source code
curl -sk "https://${TARGET_DOMAIN}" | grep -oP 'client_id=\K[^&"]+' | sort -u

# Search JavaScript files for OAuth configurations
curl -sk "https://${TARGET_DOMAIN}" | grep -oP 'src="[^"]*\.js"' | sed 's/src="//;s/"//' | \
  while read js; do
    curl -sk "https://${TARGET_DOMAIN}/${js}" 2>/dev/null | \
      grep -oP '(client_id|clientId|oauth|OAUTH)["\x27:\s]*["\x27]?\K[a-zA-Z0-9._-]+' | \
      while read id; do
        echo "[+] OAuth client ID in ${js}: ${id}"
      done
  done

# Microsoft Graph API app enumeration (if tenant ID known)
TENANT_ID=$(curl -s "https://login.microsoftonline.com/${TARGET_DOMAIN}/v2.0/.well-known/openid-configuration" | \
  jq -r '.issuer' | grep -oP '[a-f0-9-]{36}')
echo "Tenant ID: ${TENANT_ID}"

# Check for Google OAuth consent screen information
# Examine OAuth flows during login to discover scopes and permissions

# Enumerate Slack apps/integrations via workspace
curl -s "https://${TARGET_ORG}.slack.com/apps" -o /dev/null -w "%{http_code}"

# Search GitHub for OAuth tokens or client secrets
curl -sH "Authorization: token ${GITHUB_TOKEN}" \
  "https://api.github.com/search/code?q=org:${TARGET_ORG}+client_secret&per_page=10" | \
  jq '.items[] | {path: .path, repo: .repository.full_name}'
```

### Phase 5 - Third-Party Integration Mapping

Identify third-party services integrated with the target's SaaS ecosystem.

```bash
# DNS TXT record analysis for third-party verifications
dig TXT ${TARGET_DOMAIN} +short | while read record; do
  echo "$record" | grep -qi "google-site-verification" && echo "[+] Google Workspace verified"
  echo "$record" | grep -qi "ms=" && echo "[+] Microsoft 365 verified"
  echo "$record" | grep -qi "atlassian-domain-verification" && echo "[+] Atlassian verified"
  echo "$record" | grep -qi "docusign" && echo "[+] DocuSign verified"
  echo "$record" | grep -qi "facebook-domain-verification" && echo "[+] Facebook/Meta verified"
  echo "$record" | grep -qi "hubspot" && echo "[+] HubSpot verified"
  echo "$record" | grep -qi "stripe-verification" && echo "[+] Stripe verified"
  echo "$record" | grep -qi "apple-domain-verification" && echo "[+] Apple verified"
  echo "$record" | grep -qi "logmein-verification" && echo "[+] LogMeIn/GoTo verified"
  echo "$record" | grep -qi "zoom" && echo "[+] Zoom verified"
  echo "$record" | grep -qi "sendgrid" && echo "[+] SendGrid verified"
  echo "$record" | grep -qi "mailchimp" && echo "[+] Mailchimp verified"
done

# Check SPF record for email service integrations
dig TXT ${TARGET_DOMAIN} +short | grep "v=spf1" | tr ' ' '\n' | grep "include:" | \
  while read inc; do
    service=$(echo "$inc" | sed 's/include://')
    echo "$service" | grep -qi "google" && echo "[+] Google Workspace (email)"
    echo "$service" | grep -qi "outlook\|microsoft" && echo "[+] Microsoft 365 (email)"
    echo "$service" | grep -qi "sendgrid" && echo "[+] SendGrid"
    echo "$service" | grep -qi "mailchimp" && echo "[+] Mailchimp"
    echo "$service" | grep -qi "amazonses" && echo "[+] Amazon SES"
    echo "$service" | grep -qi "zendesk" && echo "[+] Zendesk"
    echo "$service" | grep -qi "freshdesk" && echo "[+] Freshdesk"
    echo "$service" | grep -qi "hubspot" && echo "[+] HubSpot"
    echo "$service" | grep -qi "salesforce" && echo "[+] Salesforce"
    echo "$service" | grep -qi "mimecast" && echo "[+] Mimecast"
  done

# Analyze web page source for third-party integrations
curl -sk "https://${TARGET_DOMAIN}" | grep -oP 'src="https?://[^"]*"' | \
  sed 's/src="//;s/"//' | awk -F/ '{print $3}' | sort | uniq -c | sort -rn

# Identify analytics and tracking integrations
curl -sk "https://${TARGET_DOMAIN}" | grep -oP '(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+|GTM-[A-Z0-9]+)' | sort -u

# Check for CRM and marketing integrations
curl -sk "https://${TARGET_DOMAIN}" | grep -iE "(intercom|drift|hubspot|marketo|pardot|eloqua|segment)" | head -10

# Wappalyzer-style technology detection
httpx -u "https://${TARGET_DOMAIN}" -tech-detect -json | jq '.technologies[]'
```

### Phase 6 - SaaS Security Configuration Assessment

Evaluate security configurations of discovered SaaS tenants.

```bash
# Check Atlassian public access settings
# Public Jira projects
curl -s "https://${TARGET_ORG}.atlassian.net/rest/api/2/project?maxResults=50" 2>/dev/null | \
  jq '.[].key'

# Public Confluence spaces
curl -s "https://${TARGET_ORG}.atlassian.net/wiki/rest/api/space?limit=50" 2>/dev/null | \
  jq '.results[].key'

# Check for public Jira issue access
curl -s "https://${TARGET_ORG}.atlassian.net/rest/api/2/search?jql=project=PROJ&maxResults=5" 2>/dev/null | \
  jq '.issues[].key'

# Check Slack workspace invitation settings
# Some workspaces allow anyone with target email domain to join
curl -s "https://${TARGET_ORG}.slack.com/signup" -o /dev/null -w "%{http_code}"

# Check for exposed Trello boards
curl -s "https://trello.com/${TARGET_ORG}/boards" 2>/dev/null | \
  grep -oP 'data-board-id="\K[^"]*'

# Google Workspace: check for public Google Groups
curl -s "https://groups.google.com/a/${TARGET_DOMAIN}/forum/" -o /dev/null -w "%{http_code}"

# Check for public GitHub repositories
curl -s "https://api.github.com/orgs/${TARGET_ORG}/repos?type=public&per_page=100" | \
  jq '.[].full_name'

# Check for exposed GitLab projects
curl -s "https://gitlab.com/api/v4/groups/${TARGET_ORG}/projects?visibility=public" | \
  jq '.[].path_with_namespace'

# Check for public Notion pages
curl -s "https://www.notion.so/${TARGET_ORG}" -o /dev/null -w "%{http_code}"

# ServiceNow knowledge base exposure
curl -s "https://${TARGET_ORG}.service-now.com/kb" -o /dev/null -w "%{http_code}"
curl -s "https://${TARGET_ORG}.service-now.com/api/now/table/kb_knowledge?sysparm_limit=5" 2>/dev/null | jq .
```

### Phase 7 - SaaS Intelligence Consolidation

Compile and analyze all discovered SaaS information into an actionable report.

```bash
# Generate executive summary categorized by service type
# Categories: Collaboration, Development, CRM/Marketing, Identity/SSO, Email
echo "=== SaaS Tenant Discovery Summary ==="
echo "Target: ${TARGET_ORG} (${TARGET_DOMAIN})"
echo "Date: $(date +%Y-%m-%d)"
echo ""
echo "Discovered SaaS Services:"
cat saas-results.txt 2>/dev/null | sort -u
echo ""
echo "SSO Provider:"
cat sso-discovery.txt 2>/dev/null
echo ""
echo "Third-Party Integrations (from DNS TXT records):"
dig TXT ${TARGET_DOMAIN} +short | tr ' ' '\n' | grep -i "include\|verification" | sort -u

# Key risk areas to highlight in reporting:
# - Public Jira/Confluence: internal project detail exposure
# - Open Slack signup: unauthorized workspace access
# - Federated SSO with exposed ADFS: password spray target
# - Public Trello boards: sensitive project data leakage
# - Exposed ServiceNow KB: internal process disclosure
```

## Quick Reference

| SaaS Platform    | Tenant URL Pattern                         | Key API Endpoint                  |
|------------------|--------------------------------------------|-----------------------------------|
| Jira/Confluence  | `ORG.atlassian.net`                        | `/rest/api/2/project`             |
| Slack            | `ORG.slack.com`                            | `/api/` (requires token)          |
| Microsoft 365    | `ORG.sharepoint.com`                       | `graph.microsoft.com`             |
| Salesforce       | `ORG.my.salesforce.com`                    | `/services/data/`                 |
| ServiceNow       | `ORG.service-now.com`                      | `/api/now/table/`                 |
| Zendesk          | `ORG.zendesk.com`                          | `/api/v2/`                        |
| Okta             | `ORG.okta.com`                             | `/api/v1/`                        |
| GitHub           | `github.com/ORG`                           | `api.github.com/orgs/ORG`        |
| GitLab           | `gitlab.com/ORG`                           | `gitlab.com/api/v4/groups/ORG`   |

| SSO Provider  | Discovery Endpoint                                      |
|---------------|---------------------------------------------------------|
| Azure AD      | `login.microsoftonline.com/DOMAIN/.well-known/openid-configuration` |
| Okta          | `ORG.okta.com/.well-known/openid-configuration`        |
| Auth0         | `ORG.auth0.com/.well-known/openid-configuration`       |
| OneLogin      | `ORG.onelogin.com/oidc/2/.well-known/openid-configuration` |
| Google        | `accounts.google.com/.well-known/openid-configuration`  |

## Constraints

- Only probe SaaS tenants belonging to the target organization
- Do not create accounts on target SaaS platforms without authorization
- Respect rate limits on SaaS APIs to avoid IP blocks or account lockouts
- Public SaaS data access does not authorize exfiltration of bulk data
- Report publicly accessible sensitive SaaS resources as findings immediately
- Do not exploit SSO misconfigurations for unauthorized access beyond scope
- Handle any discovered credentials or tokens with appropriate sensitivity
- OAuth client secrets found in public code should be reported urgently
- Document all discovered SaaS services for the client's shadow IT assessment
- Some SaaS enumeration may trigger security alerts; coordinate with the client
