---
name: evidence-preservation-guide
description: >
  Chain of custody documentation, timestamping evidence, screenshot methodology,
  HTTP log preservation, video recording best practices, evidence labeling,
  sanitizing sensitive data, secure evidence storage, and legal considerations.
  Use when preserving evidence during penetration testing engagements.
---

# Evidence Preservation Guide

## Purpose

Provide a systematic methodology for capturing, labeling, storing, and managing
evidence during authorized penetration testing engagements. Proper evidence
preservation ensures findings are reproducible, defensible in reports, and
handled in compliance with legal and contractual obligations.

## Prerequisites

- Active authorized penetration testing engagement with defined scope
- Screenshot and screen recording tools installed and configured
- Secure storage location for evidence (encrypted drive or vault)
- Evidence naming convention agreed upon with the engagement team
- Understanding of the engagement's data handling requirements
- Burp Suite or equivalent proxy configured for logging

## Core Workflow

### Phase 1 -- Evidence Framework Setup

Establish the evidence collection infrastructure before testing begins.

1. Create a structured evidence directory:
   ```
   mkdir -p evidence/{screenshots,http-logs,video,tools-output,notes,raw}
   mkdir -p evidence/screenshots/{recon,enumeration,exploitation,post-exploitation}
   mkdir -p evidence/findings/{VULN-001,VULN-002}
   ```
2. Configure system-wide timestamps to UTC for consistency:
   ```
   export TZ=UTC
   date -u
   ```
3. Start a terminal session logger to capture all commands:
   ```
   script -t 2>evidence/raw/terminal_timing.log evidence/raw/terminal_session.log
   ```
   Or use tmux logging:
   ```
   # In tmux: Ctrl+B then : then capture-pane -S - followed by save-buffer
   tmux pipe-pane -o 'cat >> evidence/raw/tmux_session_$(date +%Y%m%d_%H%M%S).log'
   ```
4. Configure Burp Suite to save project automatically:
   - Project > Project options > Save project to file periodically
   - Set auto-save interval to 15 minutes
5. Set up a timestamping function for quick evidence annotation:
   ```
   ts() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*"; }
   ```
6. Create an evidence log file for the engagement:
   ```
   echo "# Evidence Log - $(date -u '+%Y-%m-%d')" > evidence/evidence_log.md
   echo "## Engagement: [CLIENT] [TYPE]" >> evidence/evidence_log.md
   echo "## Tester: [NAME]" >> evidence/evidence_log.md
   echo "---" >> evidence/evidence_log.md
   ```

### Phase 2 -- Screenshot Methodology

Capture clear, labeled screenshots for report evidence.

1. Screenshot requirements for each finding:
   - Full browser/application window visible (not just a cropped section)
   - URL bar visible for web application findings
   - Timestamp visible in the screenshot or added as annotation
   - Terminal prompt showing hostname and user context for CLI evidence
   - Request and response visible simultaneously when possible

2. Screenshot capture commands:
   ```
   # Linux - full screen with timestamp
   import -window root evidence/screenshots/VULN-001_step1_$(date +%Y%m%d_%H%M%S).png

   # Linux - selected area
   import evidence/screenshots/VULN-001_step1_$(date +%Y%m%d_%H%M%S).png

   # Using scrot with delay
   scrot -d 3 evidence/screenshots/VULN-001_step1_%Y%m%d_%H%M%S.png

   # Using flameshot for annotated screenshots
   flameshot gui --path evidence/screenshots/
   ```

3. Screenshot naming convention:
   ```
   VULN-XXX_stepNN_description_YYYYMMDD_HHMMSS.png

   Examples:
   VULN-001_step01_login-page_20260314_143022.png
   VULN-001_step02_intercepted-request_20260314_143045.png
   VULN-001_step03_modified-parameter_20260314_143112.png
   VULN-001_step04_unauthorized-data_20260314_143130.png
   ```

4. Annotate screenshots to highlight the relevant finding:
   ```
   # Add red box highlighting using ImageMagick
   convert input.png -stroke red -strokewidth 3 -fill none \
     -draw "rectangle 100,200 400,350" output_annotated.png

   # Add text annotation
   convert input.png -pointsize 20 -fill red \
     -annotate +10+30 "VULN-001: IDOR - Unauthorized data access" output_annotated.png
   ```

5. For Burp Suite evidence:
   - Right-click the request > Copy as curl command (for reproducibility)
   - Right-click > Save item (saves request and response)
   - Use the Logger tab for persistent HTTP history

### Phase 3 -- HTTP Log Preservation

Capture and preserve HTTP traffic as evidence.

1. Configure Burp Suite logging:
   - Set Project options > HTTP > Streaming > Log to file
   - Save all traffic: `evidence/http-logs/burp_traffic_YYYYMMDD.xml`

2. Export specific requests as evidence:
   ```
   # From Burp: right-click request > Save item
   # Saves as XML with full request and response

   # From Burp: right-click > Copy as curl command
   # Paste into evidence notes for reproducibility
   ```

3. Using mitmproxy for automated HTTP logging:
   ```
   mitmproxy --mode regular --save-stream-file evidence/http-logs/mitmproxy_$(date +%Y%m%d).flow
   ```

4. Export mitmproxy flows for analysis:
   ```
   mitmdump -r evidence/http-logs/capture.flow --set flow_detail=3 \
     > evidence/http-logs/capture_readable.txt
   ```

5. Capture raw requests with curl and save output:
   ```
   curl -v -o evidence/http-logs/response_body.html \
     --dump-header evidence/http-logs/response_headers.txt \
     'https://target.example.com/api/endpoint' 2>&1 | \
     tee evidence/http-logs/curl_verbose.txt
   ```

6. Log API testing with timestamps:
   ```
   {
     echo "=== REQUEST $(date -u '+%Y-%m-%dT%H:%M:%SZ') ==="
     echo "POST /api/users HTTP/1.1"
     echo "Host: target.example.com"
     echo ""
     echo '{"user_id": 1002}'
     echo ""
     echo "=== RESPONSE ==="
     curl -s -D - 'https://target.example.com/api/users' \
       -H 'Content-Type: application/json' \
       -d '{"user_id": 1002}'
   } >> evidence/http-logs/api_testing.log
   ```

### Phase 4 -- Video Recording

Capture video evidence for complex exploitation chains.

1. Record the screen during exploitation:
   ```
   # Using ffmpeg (Linux)
   ffmpeg -f x11grab -r 15 -s 1920x1080 -i :0.0 \
     -c:v libx264 -preset ultrafast -crf 23 \
     evidence/video/VULN-001_exploitation_$(date +%Y%m%d_%H%M%S).mp4

   # Using recordmydesktop
   recordmydesktop --no-sound -o evidence/video/exploitation.ogv

   # Using OBS Studio (launch from CLI)
   obs --startrecording --scene "Pentest Recording"
   ```

2. Video recording best practices:
   - Start recording before beginning the exploitation steps
   - Narrate actions verbally or type comments in the terminal
   - Show the clock/timestamp on screen during recording
   - Keep recordings under 10 minutes; split longer chains into segments
   - Use descriptive filenames matching the finding ID

3. Convert and compress videos for report inclusion:
   ```
   ffmpeg -i raw_recording.mp4 -vf scale=1280:720 -crf 28 \
     evidence/video/VULN-001_compressed.mp4
   ```

4. Generate still frames from video for the report:
   ```
   ffmpeg -i evidence/video/VULN-001.mp4 -vf "select=eq(n\,150)" \
     -vframes 1 evidence/screenshots/VULN-001_from_video.png
   ```

### Phase 5 -- Evidence Labeling and Chain of Custody

Maintain traceable evidence records throughout the engagement.

1. Evidence log entry format:
   ```
   ### Evidence ID: E-001
   - **Finding:** VULN-001
   - **Date/Time:** 2026-03-14T14:30:22Z
   - **Tester:** [Name]
   - **Description:** Screenshot showing unauthorized access to user profile data
   - **File:** screenshots/VULN-001_step04_unauthorized-data_20260314_143022.png
   - **SHA256:** [hash]
   - **Tool Used:** Burp Suite Professional 2024.x
   - **System:** Target: app.example.com | Source: 10.10.10.50
   ```

2. Generate checksums for all evidence files:
   ```
   find evidence/ -type f \( -name "*.png" -o -name "*.xml" -o -name "*.mp4" \
     -o -name "*.log" -o -name "*.txt" \) -exec sha256sum {} \; \
     > evidence/checksums_$(date +%Y%m%d).sha256
   ```

3. Verify checksums at report delivery time:
   ```
   sha256sum -c evidence/checksums_20260314.sha256
   ```

4. Maintain an evidence inventory spreadsheet or structured log:
   ```
   | Evidence ID | Finding  | Type       | File                    | Timestamp           |
   |-------------|----------|------------|-------------------------|---------------------|
   | E-001       | VULN-001 | Screenshot | VULN-001_step01.png     | 2026-03-14T14:30Z   |
   | E-002       | VULN-001 | HTTP Log   | VULN-001_request.xml    | 2026-03-14T14:31Z   |
   | E-003       | VULN-002 | Video      | VULN-002_exploit.mp4    | 2026-03-14T15:00Z   |
   ```

### Phase 6 -- Sanitizing Sensitive Data

Remove or mask sensitive information before including in reports.

1. Redact credentials in evidence:
   ```
   # Replace passwords in log files
   sed 's/password=[^&]*/password=REDACTED/g' evidence/http-logs/api_log.txt \
     > evidence/http-logs/api_log_sanitized.txt

   # Replace Authorization headers
   sed 's/Authorization: .*/Authorization: [REDACTED]/g' log.txt > log_clean.txt
   ```

2. Mask PII in screenshots:
   ```
   # Use ImageMagick to black out sensitive regions
   convert screenshot.png -fill black -draw "rectangle 200,150 500,180" \
     screenshot_redacted.png
   ```

3. Redaction checklist before report inclusion:
   - Passwords and authentication tokens
   - Session cookies and API keys
   - Personal Identifiable Information (PII) -- names, emails, SSNs
   - Credit card numbers or financial data
   - Internal IP addresses (if client requests sanitization)
   - Other testers' credentials or tool license keys

4. Always keep unsanitized originals in secure storage separate from the report.

### Phase 7 -- Secure Storage and Legal Considerations

Store evidence securely and handle it according to legal requirements.

1. Encrypt evidence at rest:
   ```
   # Create encrypted archive
   tar czf - evidence/ | gpg --symmetric --cipher-algo AES256 \
     -o evidence_archive_$(date +%Y%m%d).tar.gz.gpg

   # Using 7z with AES-256 encryption
   7z a -p -mhe=on evidence_archive.7z evidence/
   ```

2. Secure transfer of evidence:
   ```
   # SCP to secure storage
   scp -r evidence/ user@secure-server:/engagements/CLIENT/

   # Rsync with SSH
   rsync -avz -e ssh evidence/ user@secure-server:/engagements/CLIENT/
   ```

3. Data retention policy compliance:
   - Follow the firm's data retention schedule (typically 1-3 years)
   - Delete evidence securely when retention period expires:
     ```
     shred -vfz -n 3 evidence/raw/*
     ```
   - Document the deletion in the engagement records

4. Legal considerations:
   - Evidence may be subject to legal discovery -- maintain integrity
   - Do not modify original evidence files after capture
   - Chain of custody must be documented if evidence may be used in legal proceedings
   - Comply with data protection regulations (GDPR, CCPA) when handling PII
   - Cross-border data transfer restrictions may apply

5. Access control:
   - Limit evidence access to authorized engagement team members
   - Use role-based access on shared storage
   - Log all access to evidence repositories

## Quick Reference

| Task | Command/Action |
|------|----------------|
| Start terminal logging | `script -t 2>timing.log session.log` |
| Screenshot (Linux) | `scrot -d 3 VULN-XXX_stepNN_%Y%m%d_%H%M%S.png` |
| Annotate screenshot | `convert img.png -stroke red -draw "rectangle X1,Y1 X2,Y2" out.png` |
| Record screen | `ffmpeg -f x11grab -r 15 -s 1920x1080 -i :0.0 -c:v libx264 out.mp4` |
| Generate checksums | `find evidence/ -type f -exec sha256sum {} \; > checksums.sha256` |
| Verify checksums | `sha256sum -c checksums.sha256` |
| Encrypt evidence | `tar czf - evidence/ \| gpg --symmetric -o archive.tar.gz.gpg` |
| Redact passwords | `sed 's/password=[^&]*/password=REDACTED/g' log.txt` |
| Secure delete | `shred -vfz -n 3 file` |
| UTC timestamp | `date -u '+%Y-%m-%dT%H:%M:%SZ'` |

## Constraints

- Never modify original evidence files -- work on copies for annotation and redaction
- All evidence must be timestamped in UTC for consistency across time zones
- Evidence checksums must be generated immediately after capture
- Sensitive evidence (credentials, PII) must be encrypted at rest
- Evidence must be transmitted only through secure, encrypted channels
- Follow the engagement's data handling agreement and the firm's retention policy
- PII in evidence is subject to data protection regulations -- handle accordingly
- Video evidence should be supplementary, not a replacement for static screenshots
- Evidence labeling must be consistent across the entire engagement team
- Do not store evidence on personal devices or unapproved cloud services
- Document any evidence that was accidentally lost or corrupted
- Client-owned data captured during testing remains the client's property
