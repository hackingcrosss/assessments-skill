#!/usr/bin/env python3
"""
Generate Euronext Security Assessment DOCX Report from official template.
Opens the Euronext template, preserves all formatting/charts/diagrams,
fills with VRC-reviewed findings from the VulApp blackbox penetration test.

FULL REGENERATION with ALL validated fixes:
  1. COVER PAGE: App ID = APP-02034 on cover, NOT CI-6718051
  2. TABLE TEXT: NEVER truncate -- no [:80], [:60], [:100], no '...'
  3. FIGURE NUMBERING: Sequential Figure 1, Figure 2, Figure 3...
  4. FIGURE REFERENCES: Cross-references (REF fields) in Description ", Figure N."
  5. CREDENTIALS LABEL: Blackbox = just "Credentials:" label, table handles N/A
  6. NO BLANK PAGES: Clean orphaned page breaks after section removal
  7. PAGE COUNT: updateFields=true in word/settings.xml for NUMPAGES refresh
"""

import copy
import re
import sys
import os
import zipfile
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

from docx import Document
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.shared import Pt, RGBColor, Inches, Emu
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_ALIGN_VERTICAL

# ===== CONFIGURATION =====
PROJECT_ROOT = '/home/kali/Desktop/security-profile'
ASSESSMENT_DIR = os.path.join(PROJECT_ROOT, 'assessments/vulapp/blackbox')
TEMPLATE = os.path.join(PROJECT_ROOT, 'Templates/Security_Assessment_TARGET_XXXXXXXXX_v0.1.docx')
VRC_FILE = os.path.join(ASSESSMENT_DIR, 'findings/VRC_Reviewed_Findings.md')
OUTPUT = os.path.join(ASSESSMENT_DIR, 'deliverables/Security_Assessment_Report_VulApp.docx')
SCREENSHOTS_DIR = os.path.join(ASSESSMENT_DIR, 'evidences/screenshots')
JIRA_MAPPING_FILE = os.path.join(ASSESSMENT_DIR, 'deliverables/jira_mapping.md')

TARGET = 'VulApp'
REPORT_ID = '202600123'
APP_ID = 'APP-02034'
CI_LIST = 'CI-6718051'
TESTER = 'David Barbosa'
EMAIL = 'dabarbosa@euronext.com'
DATE_START = '28/04/2026'
DATE_END = '28/04/2026'
DATE_REPORT = date.today().strftime('%d/%m/%Y')
ASSESSMENT_TYPE = 'blackbox'
TARGET_URL = 'http://127.0.0.1:5000'

JIRA_BASE_URL = 'https://jira.euronext.com/browse'

SEVERITY_COLORS = {
    'Critical': ('C00000', 'FFFFFF'),
    'High':     ('FF0000', 'FFFFFF'),
    'Medium':   ('FFC000', '000000'),
    'Low':      ('0070C0', 'FFFFFF'),
}

# Screenshot mapping: original VULN-ID -> list of (screenshot_filename, caption)
SCREENSHOT_MAP = {
    'VULN-001': [('cmdi-ping.png', 'OS Command Injection via /ping — id, whoami, uname output')],
    'VULN-002': [('sqli-union-search.png', 'UNION-based SQLi dumping credentials via /search')],
    'VULN-003': [
        ('sqli-auth-bypass-payload.png', 'SQL injection payload in login form'),
        ('sqli-auth-bypass-result.png', 'Authentication bypass — logged in as admin'),
    ],
    'VULN-004': [('pickle-deserialization.png', 'Insecure pickle deserialization via user_prefs cookie')],
    'VULN-005': [
        ('mass-assignment-register.png', 'Mass assignment injecting role=admin and balance=999999'),
        ('mass-assignment-admin-access.png', 'Admin dashboard access after mass assignment'),
    ],
    'VULN-006': [('ssrf-file-read.png', 'SSRF reading /etc/passwd via file:// protocol')],
    'VULN-007': [
        ('admin-panel-users.png', 'Admin panel access via forged session'),
        ('admin-panel-logs.png', 'Admin audit logs accessed via forged session'),
    ],
    'VULN-008': [('unauth-user-deletion.png', 'Unauthenticated user deletion via DELETE request')],
    'VULN-009': [('race-condition-wallet.png', 'Race condition double-spend on wallet transfer')],
    'VULN-010': [('path-traversal-passwd.png', 'Path traversal reading /etc/passwd')],
    'VULN-011': [('stored-xss-guestbook.png', 'Stored XSS payloads persisted in guestbook')],
    'VULN-012': [('negative-quantity-store.png', 'Negative quantity purchase crediting account')],
    'VULN-013': [('unlimited-coupon-reuse.png', 'Unlimited coupon reuse inflating balance')],
    'VULN-014': [('no-csrf-protection.png', 'Missing CSRF tokens on all forms')],
    'VULN-015': [('werkzeug-console.png', 'Werkzeug debug console exposed at /console')],
    'VULN-016': [
        ('idor-profile-1.png', 'Admin profile accessible without authentication'),
        ('idor-profile-2.png', 'User profile accessible without authentication'),
    ],
    'VULN-018': [('reflected-xss-search.png', 'Reflected XSS via search parameter')],
    'VULN-019': [('api-health-disclosure.png', 'Information disclosure via /api/health')],
    'VULN-020': [('clickjacking-poc.png', 'Clickjacking PoC — login page loaded in iframe')],
    'VULN-024': [('missing-security-headers.png', 'Missing security headers on all responses')],
}


def _load_jira_mapping(filepath):
    """Load Jira ID mapping from jira_mapping.md. Returns dict: {'VULN-001': 'VUL-12345', ...}"""
    mapping = {}
    if not os.path.exists(filepath):
        return mapping
    with open(filepath) as f:
        for line in f:
            m = re.match(r'\|\s*(VUL-\d+)\s*\|\s*(VULN-\d+)\s*\|', line)
            if m:
                mapping[m.group(2)] = m.group(1)
    return mapping


# ======================================================================
# FINDING PARSER
# ======================================================================
def parse_findings(filepath):
    text = Path(filepath).read_text(encoding='utf-8')
    findings = []
    parts = re.split(r'(?=####\s+Reviewed Finding)', text)
    for part in parts:
        if '##### Metadata' not in part:
            continue
        f = _parse_one(part)
        if f.get('title'):
            findings.append(f)
    return findings


def _parse_one(block):
    f = {}
    for section in ['##### Metadata', '##### VRC Fields', '##### VRC Computed']:
        sm = re.search(rf'{re.escape(section)}\s*\n(.*?)(?=#####|\Z)', block, re.S)
        if not sm:
            continue
        for line in sm.group(1).split('\n'):
            line = line.strip()
            m = re.match(r'^-\s*\**\s*([^:]+?):\s*\**\s*(.+)$', line)
            if m:
                key = m.group(1).strip().strip('*').strip()
                key = key.lower().replace(' ', '_').replace('-', '_')
                val = m.group(2).strip()
                val = re.sub(r'^\*+\s*', '', val)
                val = re.sub(r'\s*\*+$', '', val)
                if key in ('eoe_score', 'cia_result'):
                    val = re.sub(r'\s*\([^)]*\)\s*$', '', val)
                    val = re.sub(r'^AVERAGE\([^)]*\)\s*=\s*', '', val)
                val = val.strip()
                f[key] = val

    rc = block.split('##### Report Content')
    if len(rc) > 1:
        content = re.split(r'#####\s', rc[1])[0]
        f['description'] = _field(content, 'Description')
        f['impact_desc'] = _field(content, 'Impact')
        f['high_level_description'] = _field(content, 'High Level Description')
        f['prerequisites_text'] = _field(content, 'Prerequisites')
        f['remediation_summary'] = _field(content, 'Remediation Summary')
        f['recommendations'] = _recs(content)
        f['references'] = _refs(content)
    return f


def _field(content, name):
    m1 = re.search(rf'^- {name}:\s*(.+?)(?=\n- [A-Z]|\n#|\n---|\Z)', content, re.M | re.S)
    m2 = re.search(rf'^\*\*{name}:\*\*\s*\n(.+?)(?=\n\*\*[A-Z]|\n---|\n#|\Z)', content, re.M | re.S)
    v1 = m1.group(1).strip() if m1 else ''
    v2 = m2.group(1).strip() if m2 else ''
    return v1 if len(v1) >= len(v2) else v2


def _recs(content):
    """Parse recommendations grouped by timeframe.

    Returns dict: {'short': [...], 'medium': [...], 'long': [...]}
    """
    m1 = re.search(r'^- Recommendations:\s*\n((?:\s+(?:\d+\.|\*\*).*\n?)+)', content, re.M)
    m2 = re.search(r'^\*\*Recommendations:\*\*\s*\n((?:(?:\d+\.|\*\*).*\n?)+)', content, re.M)
    txt = (m1.group(1) if m1 else '') or (m2.group(1) if m2 else '')
    groups = {'short': [], 'medium': [], 'long': []}
    current = 'short'
    for line in txt.split('\n'):
        line = line.strip()
        if re.match(r'\*\*Short\s+term:\*\*', line):
            current = 'short'
            continue
        if re.match(r'\*\*Medium\s+term:\*\*', line):
            current = 'medium'
            continue
        if re.match(r'\*\*Long\s+term:\*\*', line):
            current = 'long'
            continue
        rm = re.match(r'\d+\.\s*(.+)', line)
        if rm:
            groups[current].append(rm.group(1).strip())
    return groups


def _refs(content):
    m1 = re.search(r'^- References:\s*(.+?)(?=\n- [A-Z]|\n#|\n---|\Z)', content, re.M | re.S)
    m2 = re.search(r'^\*\*References:\*\*\s*\n(.+?)(?=\n---|\n##|\Z)', content, re.M | re.S)
    txt = ((m1.group(1) if m1 else '') or (m2.group(1) if m2 else '')).strip()
    refs = []
    for r in txt.split('\n'):
        r = r.strip().lstrip('- ')
        if r and ('http' in r or 'CWE' in r or 'OWASP' in r):
            for part in r.split(', '):
                part = part.strip()
                if part:
                    refs.append(part)
    return refs


# ======================================================================
# XML HELPERS
# ======================================================================
def _pstyle(elem):
    pPr = elem.find(qn('w:pPr'))
    if pPr is not None:
        ps = pPr.find(qn('w:pStyle'))
        if ps is not None:
            return ps.get(qn('w:val'))
    return None


def _ptext(elem):
    return ''.join(t.text or '' for t in elem.iter(qn('w:t')))


def _mkp(style, text, bold=False):
    p = OxmlElement('w:p')
    pPr = OxmlElement('w:pPr')
    if style:
        ps = OxmlElement('w:pStyle')
        ps.set(qn('w:val'), style)
        pPr.append(ps)
    p.append(pPr)
    if text:
        r = OxmlElement('w:r')
        if bold:
            rPr = OxmlElement('w:rPr')
            rPr.append(OxmlElement('w:b'))
            r.append(rPr)
        t = OxmlElement('w:t')
        t.text = text
        t.set(qn('xml:space'), 'preserve')
        r.append(t)
        p.append(r)
    return p


def _join_prose(items):
    """Join a list of recommendation strings into prose."""
    cleaned = []
    for r in items:
        r = r.strip().rstrip('.')
        if not r:
            continue
        if r[0].isupper() and len(r) > 1 and r[1].islower():
            r = r[0].lower() + r[1:]
        cleaned.append(r)
    if not cleaned:
        return ''
    if len(cleaned) == 1:
        return 'It is recommended to ' + cleaned[0] + '.'
    body = ', '.join(cleaned[:-1]) + ', and ' + cleaned[-1]
    return 'It is recommended to ' + body + '.'


def _build_rec_paragraphs(rec_groups):
    """Build recommendation paragraphs organized by timeframe."""
    elems = []
    elems.append(_mkp('Normal', 'Recommendations:', bold=True))
    for key, label in [('short', 'Short term: '), ('medium', 'Medium term: '), ('long', 'Long term: ')]:
        items = rec_groups.get(key, [])
        if items:
            elems.append(_mkp_prefix(label, _join_prose(items)))
    return elems


def _mkp_prefix(prefix, text, style='Normal'):
    p = OxmlElement('w:p')
    pPr = OxmlElement('w:pPr')
    ps = OxmlElement('w:pStyle')
    ps.set(qn('w:val'), style)
    pPr.append(ps)
    p.append(pPr)
    r1 = OxmlElement('w:r')
    rPr = OxmlElement('w:rPr')
    rPr.append(OxmlElement('w:b'))
    r1.append(rPr)
    t1 = OxmlElement('w:t')
    t1.text = prefix
    t1.set(qn('xml:space'), 'preserve')
    r1.append(t1)
    p.append(r1)
    if text:
        r2 = OxmlElement('w:r')
        t2 = OxmlElement('w:t')
        t2.text = text
        t2.set(qn('xml:space'), 'preserve')
        r2.append(t2)
        p.append(r2)
    return p


HYPERLINK_REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink'

CWE_NAMES = {
    '20': 'Improper Input Validation',
    '22': 'Improper Limitation of a Pathname to a Restricted Directory',
    '78': 'Improper Neutralization of Special Elements used in an OS Command',
    '79': 'Improper Neutralization of Input During Web Page Generation',
    '89': 'Improper Neutralization of Special Elements used in an SQL Command',
    '200': 'Exposure of Sensitive Information to an Unauthorized Actor',
    '287': 'Improper Authentication',
    '306': 'Missing Authentication for Critical Function',
    '307': 'Improper Restriction of Excessive Authentication Attempts',
    '328': 'Use of Weak Hash',
    '330': 'Use of Insufficiently Random Values',
    '346': 'Origin Validation Error',
    '352': 'Cross-Site Request Forgery',
    '362': 'Concurrent Execution using Shared Resource with Improper Synchronization',
    '384': 'Session Fixation',
    '489': 'Active Debug Code',
    '502': 'Deserialization of Untrusted Data',
    '521': 'Weak Password Requirements',
    '613': 'Insufficient Session Expiration',
    '614': 'Sensitive Cookie in HTTPS Session Without Secure Attribute',
    '639': 'Authorization Bypass Through User-Controlled Key',
    '693': 'Protection Mechanism Failure',
    '798': 'Use of Hard-coded Credentials',
    '799': 'Improper Control of Interaction Frequency',
    '862': 'Missing Authorization',
    '863': 'Incorrect Authorization',
    '915': 'Improperly Controlled Modification of Dynamically-Determined Object Attributes',
    '916': 'Use of Password Hash With Insufficient Computational Effort',
    '918': 'Server-Side Request Forgery',
    '942': 'Permissive Cross-domain Policy with Untrusted Domains',
    '1021': 'Improper Restriction of Rendered UI Layers or Frames',
}

OWASP_LABELS = {
    'Command_Injection': 'OWASP - Command Injection',
    'SQL_Injection': 'OWASP - SQL Injection',
    'Cross-site_Scripting': 'OWASP - Cross-site Scripting (XSS)',
    'Top10': 'OWASP Top 10',
    'cheatsheetseries': 'OWASP Cheat Sheet',
    'www-project-web-security-testing-guide': 'OWASP Testing Guide',
    'www-community/attacks': 'OWASP - Attack Reference',
    'www-community/vulnerabilities': 'OWASP - Vulnerability Reference',
    'www-project-application-security-verification-standard': 'OWASP ASVS',
}


def _friendly_ref(url):
    """Convert a raw URL into a descriptive display label."""
    cwe_m = re.search(r'cwe\.mitre\.org/data/definitions/(\d+)', url)
    if cwe_m:
        cid = cwe_m.group(1)
        name = CWE_NAMES.get(cid, '')
        if name:
            return f'CWE - CWE-{cid}: {name}'
        return f'CWE - CWE-{cid}'

    mitre_m = re.search(r'attack\.mitre\.org/techniques/(T\d+(?:/\d+)?)', url)
    if mitre_m:
        tid = mitre_m.group(1).replace('/', '.')
        return f'MITRE ATT&CK - {tid}'

    if 'owasp.org' in url:
        for key, label in OWASP_LABELS.items():
            if key in url:
                return label
        return 'OWASP Reference'

    if 'cisecurity.org' in url:
        return 'CIS Benchmark Reference'

    return url


CIS_CONTROL_URLS = {
    '3':  'https://www.cisecurity.org/controls/data-protection',
    '6':  'https://www.cisecurity.org/controls/access-control-management',
    '16': 'https://www.cisecurity.org/controls/application-software-security',
}


def _cis_to_url(text):
    """Convert CIS Control text reference to a URL."""
    m = re.search(r'CIS Control (\d+)', text)
    if m:
        ctrl = m.group(1)
        return CIS_CONTROL_URLS.get(ctrl, 'https://www.cisecurity.org/controls/v8')
    return 'https://www.cisecurity.org/controls/v8'


def _mkp_ref(doc_part, style, ref_text):
    p = OxmlElement('w:p')
    pPr = OxmlElement('w:pPr')
    if style:
        ps = OxmlElement('w:pStyle')
        ps.set(qn('w:val'), style)
        pPr.append(ps)
    p.append(pPr)

    url_match = re.search(r'(https?://\S+)', ref_text)
    if url_match:
        url = url_match.group(1)
        display = _friendly_ref(url)
    elif ref_text.strip().startswith('CIS Control'):
        url = _cis_to_url(ref_text)
        display = ref_text.strip()
    else:
        url = None
        display = ref_text

    if url:
        r_id = doc_part.relate_to(url, HYPERLINK_REL, is_external=True)
        hl = OxmlElement('w:hyperlink')
        hl.set(qn('r:id'), r_id)
        run = OxmlElement('w:r')
        rPr = OxmlElement('w:rPr')
        rStyle = OxmlElement('w:rStyle')
        rStyle.set(qn('w:val'), 'Hyperlink')
        rPr.append(rStyle)
        run.append(rPr)
        t = OxmlElement('w:t')
        t.text = display
        t.set(qn('xml:space'), 'preserve')
        run.append(t)
        hl.append(run)
        p.append(hl)
    else:
        r = OxmlElement('w:r')
        t = OxmlElement('w:t')
        t.text = display
        t.set(qn('xml:space'), 'preserve')
        r.append(t)
        p.append(r)
    return p


def _cell_text(tc, text):
    for t_elem in tc.iter(qn('w:t')):
        t_elem.text = text
        t_elem.set(qn('xml:space'), 'preserve')
        return
    p = tc.find(qn('w:p'))
    if p is None:
        p = OxmlElement('w:p')
        tc.append(p)
    r = OxmlElement('w:r')
    t = OxmlElement('w:t')
    t.text = text
    t.set(qn('xml:space'), 'preserve')
    r.append(t)
    p.append(r)


def _cell_hyperlink(cell, display, url, doc_part):
    """Replace cell content with a clickable hyperlink."""
    tc = cell._tc
    for p_old in tc.findall(qn('w:p')):
        tc.remove(p_old)
    p = OxmlElement('w:p')
    r_id = doc_part.relate_to(url, HYPERLINK_REL, is_external=True)
    hl = OxmlElement('w:hyperlink')
    hl.set(qn('r:id'), r_id)
    run = OxmlElement('w:r')
    rPr = OxmlElement('w:rPr')
    rStyle = OxmlElement('w:rStyle')
    rStyle.set(qn('w:val'), 'Hyperlink')
    rPr.append(rStyle)
    run.append(rPr)
    t = OxmlElement('w:t')
    t.text = display
    t.set(qn('xml:space'), 'preserve')
    run.append(t)
    hl.append(run)
    p.append(hl)
    tc.append(p)


def _cell_shading(tc, fill):
    tcPr = tc.find(qn('w:tcPr'))
    if tcPr is None:
        tcPr = OxmlElement('w:tcPr')
        tc.insert(0, tcPr)
    for s in tcPr.findall(qn('w:shd')):
        tcPr.remove(s)
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), fill)
    tcPr.append(shd)


def _cell_color(tc, color_val):
    for r in tc.iter(qn('w:r')):
        rPr = r.find(qn('w:rPr'))
        if rPr is None:
            rPr = OxmlElement('w:rPr')
            r.insert(0, rPr)
        for c in rPr.findall(qn('w:color')):
            rPr.remove(c)
        col = OxmlElement('w:color')
        col.set(qn('w:val'), color_val)
        rPr.append(col)


def _mktbl(template_tbl, finding):
    tbl = copy.deepcopy(template_tbl)
    sev = finding.get('final_severity', 'High')
    cat = finding.get('vrc_category2', finding.get('vrc_category', 'Application Level'))
    mit = finding.get('mitigation_cost', 'Medium')
    fill, tcol = SEVERITY_COLORS.get(sev, ('FF0000', 'FFFFFF'))

    rows = tbl.findall(qn('w:tr'))
    if len(rows) >= 1:
        cells = rows[0].findall(qn('w:tc'))
        if len(cells) >= 4:
            _cell_text(cells[0], 'Category')
            _cell_text(cells[1], cat)
            _cell_text(cells[2], 'Severity')
            _cell_text(cells[3], sev)
            _cell_shading(cells[3], fill)
            _cell_color(cells[3], tcol)
    if len(rows) >= 2:
        cells = rows[1].findall(qn('w:tc'))
        if len(cells) >= 4:
            _cell_text(cells[0], 'Mitigation Cost')
            _cell_text(cells[1], mit)
            _cell_text(cells[2], 'Severity')
            _cell_text(cells[3], sev)
            _cell_shading(cells[3], fill)
            _cell_color(cells[3], tcol)
    while len(rows) > 2:
        tbl.remove(rows[-1])
        rows = tbl.findall(qn('w:tr'))
    return tbl


# ======================================================================
# TEXT REPLACEMENT
# ======================================================================
def _rep(para, old, new):
    if old not in para.text:
        return False
    found = False
    for run in para.runs:
        if old in run.text:
            run.text = run.text.replace(old, new)
            found = True
    if found:
        return True
    if para.runs:
        para.runs[0].text = para.text.replace(old, new)
        for r in para.runs[1:]:
            r.text = ''
    return True


def _rep_all(doc, old, new):
    for p in doc.paragraphs:
        _rep(p, old, new)
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    _rep(p, old, new)


def _set(para, text):
    if para.runs:
        para.runs[0].text = text
        for r in para.runs[1:]:
            r.text = ''
    else:
        para.add_run(text)


# ======================================================================
# TABLE OPERATIONS
# ======================================================================
def fill_mgmt_summary(table, findings):
    """Fill Management Summary table -- FULL text, NO truncation."""
    while len(table.rows) > 1:
        table._tbl.remove(table.rows[-1]._tr)
    for f in findings:
        row = table.add_row()
        sev = f.get('final_severity', 'High')
        # FIX #2: NEVER truncate -- full text verbatim from VRC
        title = f.get('title', '')
        knowledge = f.get('eoe_label', 'Easy')
        privilege = f.get('privilege_required', 'No privilege')
        likelihood = f.get('likelihood', 'Almost certain')
        impact = f.get('impact', 'Moderate')

        c = row.cells
        c[0].text = sev
        c[1].text = title
        c[2].text = knowledge
        c[3].text = privilege
        c[4].text = likelihood
        c[5].text = impact
        fill, tcol = SEVERITY_COLORS.get(sev, ('FF0000', 'FFFFFF'))
        _cell_shading(c[0]._tc, fill)
        _cell_color(c[0]._tc, tcol)


def fill_pentest_overview(table, findings, doc_part):
    """Fill Pentest Overview table with High Level Description + Remediation Summary (VRC Excel fields)."""
    while len(table.rows) > 1:
        table._tbl.remove(table.rows[-1]._tr)
    for f in findings:
        row = table.add_row()
        sev = f.get('final_severity', 'High')
        c = row.cells
        c[0].text = sev
        vul_id = f.get('vul_id', '')
        if vul_id and vul_id.startswith('VUL-'):
            url = f'{JIRA_BASE_URL}/{vul_id}'
            _cell_hyperlink(c[1], vul_id, url, doc_part)
        else:
            c[1].text = vul_id
        c[2].text = f.get('title', '')
        c[3].text = f.get('high_level_description', '') or f.get('description', '') or ''
        c[4].text = f.get('remediation_summary', '') or ''
        fill, tcol = SEVERITY_COLORS.get(sev, ('FF0000', 'FFFFFF'))
        _cell_shading(c[0]._tc, fill)
        _cell_color(c[0]._tc, tcol)


def clear_table_warning(table, msg):
    while len(table.rows) > 1:
        table._tbl.remove(table.rows[-1]._tr)
    row = table.add_row()
    cells = row.cells
    if len(cells) > 1:
        cells[0].merge(cells[-1])
    p = cells[0].paragraphs[0]
    run = p.add_run(msg)
    run.bold = True
    rPr = run._r.get_or_add_rPr()
    hl = OxmlElement('w:highlight')
    hl.set(qn('w:val'), 'yellow')
    rPr.append(hl)


def fill_credentials_blackbox(table):
    """Fill credentials table for blackbox -- N/A."""
    while len(table.rows) > 1:
        table._tbl.remove(table.rows[-1]._tr)
    row = table.add_row()
    cells = row.cells
    if len(cells) > 1:
        cells[0].merge(cells[-1])
    cells[0].text = 'N/A -- Blackbox assessment, no credentials provided'


# ======================================================================
# SEVERITY COUNT REPLACEMENT
# ======================================================================
def replace_counts(doc, findings, total, n_crit, n_high, n_med, n_low):
    highest = 'CRITICAL' if n_crit > 0 else ('HIGH' if n_high > 0 else ('MEDIUM' if n_med > 0 else 'LOW'))

    sev_titles = {}
    for f in findings:
        s = f.get('final_severity', '')
        if s == 'Informational':
            continue
        sev_titles.setdefault(s, []).append(f.get('title', ''))

    def _sev_desc(sev_label, count):
        if count == 0:
            return f'No {sev_label} rated vulnerabilities were identified.'
        titles = sev_titles.get(sev_label, [])
        names = ', '.join(t for t in titles if t)
        return f'The {sev_label} rated vulnerabilities include {names}.'

    high_occ = 0
    med_occ = 0
    low_occ = 0

    for para in doc.paragraphs:
        text = para.text.strip()

        if 'there were found a total of [X] vulnerabilities' in text:
            _set(para, (
                f'During this assessment, there were found a total of {total} vulnerabilities: '
                f'{n_crit} considered Critical Severity, {n_high} considered High Severity, '
                f'{n_med} considered Medium Severity and {n_low} considered Low Severity.'
            ))

        elif 'Penetration Testing Assessment' in text and '[X]' in text:
            _set(para, (
                f'From the Penetration Testing Assessment to {TARGET}, resulted a total of '
                f'{total} vulnerabilities: {n_crit} Critical, {n_high} High, {n_med} Medium and {n_low} Low.'
            ))

        elif 'Source Code of' in text and '[X]' in text:
            _set(para, 'Source Code Review was not performed in this black-box assessment.')

        elif 'Configuration Assessment to' in text and '[X]' in text:
            _set(para, 'Configuration Assessment was not performed in this black-box assessment.')

        elif text.startswith('The Critical rated vulnerabilities') and ('...' in text or '…' in text):
            _set(para, _sev_desc('Critical', n_crit))

        elif text.startswith('The High rated vulnerabilities') and ('...' in text or '…' in text):
            if high_occ == 0:
                _set(para, _sev_desc('High', n_high))
            else:
                _set(para, 'Configuration Assessment was not performed in this black-box assessment.')
            high_occ += 1

        elif text.startswith('The Medium rated vulnerabilities') and ('...' in text or '…' in text):
            if med_occ == 0:
                _set(para, _sev_desc('Medium', n_med))
            else:
                _set(para, '')
            med_occ += 1

        elif text.startswith('The Low rated vulnerabilities') and ('...' in text or '…' in text):
            if low_occ == 0:
                _set(para, _sev_desc('Low', n_low))
            else:
                _set(para, '')
            low_occ += 1

        elif 'overall Risk is' in text:
            _set(para, (
                f'The overall Risk is {highest}, considering the highest vulnerability '
                f'severity identified in this security audit.'
            ))

        elif text.startswith('Classified as') and 'severity:' in text.lower():
            _set(para, 'Source Code Review was not performed in this black-box assessment.')

        elif '<Vuln Name>' in text:
            _set(para, '')


# ======================================================================
# TABLE FORMATTING
# ======================================================================
def format_table_cells(table, font_name='Calibri Light', font_size=9):
    for row in table.rows:
        for cell in row.cells:
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            for para in cell.paragraphs:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in para.runs:
                    run.font.name = font_name
                    run.font.size = Pt(font_size)


def bold_severity_column(table):
    if not table.rows:
        return
    header = table.rows[0]
    sev_col = None
    for ci, cell in enumerate(header.cells):
        if cell.text.strip() == 'Severity':
            sev_col = ci
            break
    if sev_col is None:
        return
    for row in table.rows[1:]:
        cell = row.cells[sev_col]
        for para in cell.paragraphs:
            for run in para.runs:
                run.bold = True


# ======================================================================
# SECTION REMOVAL
# ======================================================================
def _remove_section(body, heading_style, heading_text, next_heading_styles, next_heading_texts=None):
    children = list(body)
    start_idx = None
    end_idx = None

    for i, child in enumerate(children):
        style = _pstyle(child)
        text = _ptext(child).strip()
        if start_idx is None:
            if style == heading_style and heading_text in text:
                start_idx = i
        else:
            if style in next_heading_styles:
                if next_heading_texts is None or any(nt in text for nt in next_heading_texts):
                    end_idx = i
                    break
                if style in ('Heading1', 'Heading2', 'Heading 1NoToc', 'Heading1NoToc'):
                    end_idx = i
                    break

    if start_idx is None:
        return 0
    if end_idx is None:
        end_idx = len(children)

    removed = 0
    for elem in children[start_idx:end_idx]:
        body.remove(elem)
        removed += 1
    return removed


def remove_blackbox_sections(doc, assessment_type):
    if assessment_type not in ('blackbox', 'greybox'):
        return
    body = doc.element.body
    _remove_section(body, 'Heading3', 'Source Code Review',
                    ['Heading3', 'Heading2', 'Heading1'])
    _remove_section(body, 'Heading3', 'Configuration Assessment',
                    ['Heading3', 'Heading2', 'Heading1'])
    _remove_section(body, 'Heading2', 'Source Code Review',
                    ['Heading2', 'Heading1'])
    _remove_section(body, 'Heading2', 'Configuration Assessment',
                    ['Heading2', 'Heading1'])


def remove_post_cleanup_if_empty(doc):
    body = doc.element.body
    _remove_section(body, 'Heading3', 'Post Assessment Cleanup',
                    ['Heading3', 'Heading2', 'Heading1'])


def _section_has_content(body, heading_style, heading_text, stop_styles):
    children = list(body)
    in_section = False
    for child in children:
        if child.tag.endswith('}sectPr') or 'sectPr' in child.tag:
            continue
        style = _pstyle(child)
        text = _ptext(child).strip()
        if not in_section:
            if style == heading_style and heading_text in text:
                in_section = True
            continue
        if style in stop_styles:
            break
        if not text:
            continue
        if text.startswith('(') and text.endswith(')'):
            continue
        if text.startswith('<') and text.endswith('>'):
            continue
        if text in ('…', '...', 'N/A', 'n/a', 'No additional improvements.',
                     'No additional improvements'):
            continue
        return True
    return False


def _remove_section_keep_sectpr(body, heading_style, heading_text, stop_styles):
    children = list(body)
    start_idx = None
    end_idx = None
    for i, child in enumerate(children):
        style = _pstyle(child)
        text = _ptext(child).strip()
        if start_idx is None:
            if style == heading_style and heading_text in text:
                start_idx = i
        else:
            if style in stop_styles:
                end_idx = i
                break
    if start_idx is None:
        return 0
    if end_idx is None:
        end_idx = len(children)
    removed = 0
    for elem in children[start_idx:end_idx]:
        tag = elem.tag.split('}')[-1] if '}' in elem.tag else elem.tag
        if tag == 'sectPr':
            continue
        body.remove(elem)
        removed += 1
    return removed


def remove_empty_trailing_sections(doc):
    body = doc.element.body
    for hstyle in ('Heading1', 'Heading1NoToc'):
        if not _section_has_content(body, hstyle, 'Improvement',
                                    ['Heading1', 'Heading1NoToc']):
            _remove_section_keep_sectpr(body, hstyle, 'Improvement',
                                        ['Heading1', 'Heading1NoToc'])
    for hstyle in ('Heading1', 'Heading1NoToc'):
        if not _section_has_content(body, hstyle, 'Annex',
                                    ['Heading1', 'Heading1NoToc']):
            _remove_section_keep_sectpr(body, hstyle, 'Annex',
                                        ['Heading1', 'Heading1NoToc'])


# ======================================================================
# BLANK PAGE CLEANUP (FIX #6)
# ======================================================================
def clean_orphaned_page_breaks(doc):
    body = doc.element.body
    children = list(body)
    to_remove = []
    prev_was_break = False
    for child in children:
        is_para = child.tag.endswith('}p') or ('}' not in child.tag and child.tag == 'p')
        if not is_para:
            prev_was_break = False
            continue
        text = _ptext(child).strip()
        br_elem = child.find('.//' + qn('w:br'))
        is_page_break = False
        if br_elem is not None and br_elem.get(qn('w:type')) == 'page':
            is_page_break = True

        if is_page_break and not text:
            if prev_was_break:
                to_remove.append(child)
            else:
                prev_was_break = True
        elif text:
            prev_was_break = False
            style = _pstyle(child)
            if style and 'Heading' in style:
                prev_was_break = False
        # Empty paragraphs without page break don't reset
    for elem in to_remove:
        body.remove(elem)
    return len(to_remove)


# ======================================================================
# MANAGEMENT SUMMARY FIXES
# ======================================================================
def fix_mgmt_summary_bullets(doc, assessment_type):
    to_remove = []
    for i, para in enumerate(doc.paragraphs):
        style = para.style.name if para.style else ''
        text = para.text.strip()
        if style == 'List Paragraph':
            if assessment_type in ('blackbox', 'greybox'):
                if text == 'Source Code Review':
                    to_remove.append(para)
                elif text == 'Configuration Assessment':
                    to_remove.append(para)
            if text in ('<…>', '<...>', ''):
                prev_style = doc.paragraphs[i - 1].style.name if i > 0 else ''
                prev_text = doc.paragraphs[i - 1].text.strip() if i > 0 else ''
                if prev_style == 'List Paragraph' or prev_text in (
                    'Penetration Testing', 'Source Code Review',
                    'Configuration Assessment'):
                    to_remove.append(para)

    body = doc.element.body
    for para in to_remove:
        body.remove(para._p)


def fix_date_red(doc):
    for para in doc.paragraphs:
        if 'The assessment was performed from' not in para.text:
            continue
        for run in para.runs:
            if DATE_START in run.text:
                run.font.color.rgb = RGBColor(0xFF, 0x00, 0x00)
                break
        break


def fix_adopted_posture(doc, assessment_type):
    if assessment_type not in ('blackbox', 'greybox'):
        return
    body = doc.element.body
    for para in doc.paragraphs:
        text = para.text.strip()
        if 'Access to source code repositories' in text:
            body.remove(para._p)
            return
        if 'Not applicable - black-box assessment, no source code access' in text:
            body.remove(para._p)
            return


def _warn_text(text):
    r = OxmlElement('w:r')
    rPr = OxmlElement('w:rPr')
    rPr.append(OxmlElement('w:b'))
    c = OxmlElement('w:color')
    c.set(qn('w:val'), '000000')
    rPr.append(c)
    hl = OxmlElement('w:highlight')
    hl.set(qn('w:val'), 'yellow')
    rPr.append(hl)
    r.append(rPr)
    t = OxmlElement('w:t')
    t.text = text
    t.set(qn('xml:space'), 'preserve')
    r.append(t)
    return r


def fix_environment_and_code(doc, assessment_type):
    body = doc.element.body
    ci_url = f'https://jira.euronext.com/browse/{CI_LIST}'

    for i, para in enumerate(doc.paragraphs):
        text = para.text.strip()
        style = para.style.name if para.style else ''

        # FIX #5: Credentials for blackbox
        if text == 'Credentials:' and 'Bullet' in style:
            if assessment_type == 'blackbox':
                para.clear()
                para.add_run('Credentials: N/A')

        if text == 'Pipeline:':
            if assessment_type in ('blackbox', 'greybox'):
                if i + 1 < len(doc.paragraphs):
                    nxt = doc.paragraphs[i + 1]
                    nxt_style = nxt.style.name if nxt.style else ''
                    if 'List' in nxt_style:
                        nxt.clear()
                        nxt.add_run('N/A')

        if text == 'GitLab Repository:':
            if assessment_type in ('blackbox', 'greybox'):
                if i + 1 < len(doc.paragraphs):
                    nxt = doc.paragraphs[i + 1]
                    nxt_style = nxt.style.name if nxt.style else ''
                    if 'List' in nxt_style:
                        nxt.clear()
                        nxt.add_run('N/A')

        if text == 'Build/Application Version:':
            if i + 1 < len(doc.paragraphs):
                nxt = doc.paragraphs[i + 1]
                nxt_style = nxt.style.name if nxt.style else ''
                if 'List' in nxt_style:
                    nxt.clear()
                    nxt._p.append(_warn_text('[TODO: Insert application version]'))

        if text == 'JIRA Ticket:':
            if i + 1 < len(doc.paragraphs):
                nxt = doc.paragraphs[i + 1]
                nxt_style = nxt.style.name if nxt.style else ''
                if 'List' in nxt_style:
                    nxt.clear()
                    nxt._p.append(_warn_text('[TODO: Insert JIRA ticket URL]'))

        if 'JIRA CMDB' in text and 'Business Service Catalog' in text:
            items_to_fix = []
            for j in range(i + 1, min(i + 4, len(doc.paragraphs))):
                nxt = doc.paragraphs[j]
                nxt_style = nxt.style.name if nxt.style else ''
                if 'List' in nxt_style or nxt_style == 'List Paragraph':
                    items_to_fix.append(nxt)
                else:
                    break
            if items_to_fix:
                _set(items_to_fix[0], ci_url)
                for extra in items_to_fix[1:]:
                    body.remove(extra._p)


def remove_warning_paragraph(doc, warning_text):
    body = doc.element.body
    for para in doc.paragraphs:
        if warning_text in para.text:
            body.remove(para._p)
            return True
    return False


# ======================================================================
# SCREENSHOT CAPTURE
# ======================================================================
def capture_screenshot(url, output_path):
    for tool in ['cutycapt', 'wkhtmltoimage']:
        try:
            if tool == 'cutycapt':
                subprocess.run(
                    ['cutycapt', f'--url={url}', f'--out={output_path}',
                     '--min-width=1024', '--min-height=768', '--delay=2000'],
                    capture_output=True, timeout=15)
            else:
                subprocess.run(
                    ['wkhtmltoimage', '--width', '1024', '--height', '768',
                     url, output_path],
                    capture_output=True, timeout=15)
            if Path(output_path).exists() and Path(output_path).stat().st_size > 0:
                return True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return False


def replace_screenshot_placeholder(doc, screenshot_path):
    if not Path(screenshot_path).exists():
        return False
    body = doc.element.body
    inserted = False

    for i, para in enumerate(doc.paragraphs):
        drawings = para._p.findall('.//' + qn('w:drawing'))
        if not drawings:
            continue
        if i > 0:
            prev_text = doc.paragraphs[i - 1].text
            if 'Insert below image' not in prev_text and \
               'Application screenshot' not in prev_text and \
               'Application Main Page' not in prev_text:
                if prev_text.strip() and 'WARNING' not in prev_text:
                    continue
        if i + 1 < len(doc.paragraphs):
            next_text = doc.paragraphs[i + 1].text
            next_style = doc.paragraphs[i + 1].style.name if doc.paragraphs[i + 1].style else ''
            if 'Caption' not in next_style and 'Figure' not in next_text:
                continue

        para.clear()
        para.add_run().add_picture(screenshot_path, width=Inches(5.5))
        inserted = True
        break

    if not inserted:
        return False

    remove_warning_paragraph(doc, 'Application screenshot not available - automated')
    remove_warning_paragraph(doc, 'Application screenshot not available')

    for para in doc.paragraphs:
        style = para.style.name if para.style else ''
        if 'Caption' in style and 'Figure 2' in para.text:
            _set(para, f'Figure 2 - {TARGET} main page')
            break
        if 'Caption' in style and 'MyEuronext' in para.text:
            _set(para, f'Figure 2 - {TARGET} main page')
            break

    return True


# ======================================================================
# SECTION WARNINGS
# ======================================================================
def add_warnings(doc, skip_screenshot=False):
    def _warn_run(run):
        run.bold = True
        rPr = run._r.get_or_add_rPr()
        c = OxmlElement('w:color')
        c.set(qn('w:val'), '000000')
        rPr.append(c)
        hl = OxmlElement('w:highlight')
        hl.set(qn('w:val'), 'yellow')
        rPr.append(hl)

    for para in doc.paragraphs:
        text = para.text

        if 'Insert below image of Application Main Page' in text:
            if skip_screenshot:
                para.clear()
            else:
                para.clear()
                _warn_run(para.add_run(
                    '[WARNING: Application screenshot not available - automated black-box assessment]'
                ))

        elif 'Insert and edit below graph' in text:
            para.clear()

        elif 'Insert and remove below the sections' in text:
            para.clear()

        elif text.strip() == '<…>' or text.strip() == '<...>':
            para.clear()

        elif text.strip() in ('URL, …', 'URL, ...', 'URL, …'):
            para.clear()
            para.add_run(TARGET_URL)

        elif text.strip() == '…' or text.strip() == '...':
            style = para.style.name if para.style else ''
            if 'List' in style:
                para.clear()

        elif 'only fill in case there is source code review' in text:
            para.clear()
            _warn_run(para.add_run('[Not applicable - no source code review]'))

        # FIX #1: Cover page App ID
        elif 'APP-XXXXX / CI-XXXXXXX' in text:
            _rep(para, 'APP-XXXXX / CI-XXXXXXX', APP_ID)
        elif 'APP-XXXXX' in text:
            _rep(para, 'APP-XXXXX', APP_ID)


# ======================================================================
# FINDINGS SECTION REBUILD (with screenshots and figure numbering)
# ======================================================================
_figure_counter = 3  # Figure 1 = severity chart, Figure 2 = app screenshot


def rebuild_findings(doc, findings, meta_template):
    global _figure_counter
    body = doc.element.body
    children = list(body)

    start_idx = None
    end_idx = None
    in_findings = False

    for i, child in enumerate(children):
        if not child.tag.endswith('}p') and 'p' not in child.tag:
            continue
        style = _pstyle(child)
        text = _ptext(child)

        if style == 'Heading1' and text.strip() == 'Findings':
            in_findings = True

        if in_findings and style == 'Heading3' and 'VUL-' in text and start_idx is None:
            start_idx = i

        if style in ('Heading1', 'Heading1NoToc') and 'Improvement' in text:
            end_idx = i
            break

    if start_idx is None or end_idx is None:
        print(f'  WARNING: finding boundaries not found (start={start_idx}, end={end_idx})')
        return

    to_remove = children[start_idx:end_idx]
    for elem in to_remove:
        body.remove(elem)

    anchor = list(body)[start_idx]

    doc_part = doc.part
    for finding in findings:
        elems = _build_finding(finding, meta_template, doc_part)
        for e in elems:
            anchor.addprevious(e)


def _mkp_pagebreak():
    p = OxmlElement('w:p')
    pPr = OxmlElement('w:pPr')
    r = OxmlElement('w:r')
    br = OxmlElement('w:br')
    br.set(qn('w:type'), 'page')
    r.append(br)
    p.append(pPr)
    p.append(r)
    return p


def _build_finding(f, meta_template, doc_part):
    global _figure_counter
    elems = []
    vul_id = f.get('vul_id', 'VUL-XXXXX')
    original_id = f.get('_original_id', '')
    title = f.get('title', '')
    desc = f.get('description', '')
    impact = f.get('impact_desc', '')
    affected = f.get('affected_components', f.get('affected', ''))
    recs = f.get('recommendations', [])
    refs = f.get('references', [])
    priv = f.get('privilege_required', '')
    prereqs = f.get('prerequisites_text', '')

    if not prereqs:
        if 'No' in priv or 'None' in priv:
            prereqs = 'No authentication required.'
        elif 'Standard' in priv:
            prereqs = 'Standard user authentication required.'
        elif 'Elevated' in priv:
            prereqs = 'Elevated/admin privileges required.'
        else:
            prereqs = priv or 'N/A'

    # Get screenshots for this finding
    screenshots = SCREENSHOT_MAP.get(original_id, [])
    valid_screenshots = []
    for ss_file, ss_caption in screenshots:
        ss_path = os.path.join(SCREENSHOTS_DIR, ss_file)
        if os.path.exists(ss_path):
            valid_screenshots.append((ss_path, ss_caption))

    # Assign figure numbers
    figure_refs = []
    for ss_path, ss_caption in valid_screenshots:
        figure_refs.append((_figure_counter, ss_path, ss_caption))
        _figure_counter += 1

    # Page break before each finding
    elems.append(_mkp_pagebreak())

    # Heading 3
    elems.append(_mkp('Heading3', f'{vul_id} | {title}'))

    # Blank line
    elems.append(_mkp('Normal', ''))

    # Metadata table
    elems.append(_mktbl(meta_template, f))

    # Blank line
    elems.append(_mkp('Normal', ''))

    # Description with cross-reference fields for figures
    fig_num_list = [fr[0] for fr in figure_refs]
    elems.append(_mkp_desc_with_crossrefs(desc, fig_num_list))

    # Impact (no blank line before it)
    elems.append(_mkp_prefix('Impact: ', impact))

    # Prerequisites
    elems.append(_mkp_prefix('Prerequisites: ', prereqs))

    # Endpoint
    elems.append(_mkp_prefix('Endpoint: ', ''))
    elems.append(_mkp('ListParagraph', affected or 'N/A'))

    # Insert screenshots with bookmarked figure captions
    if figure_refs:
        elems.append(_mkp('Normal', 'Evidences:', bold=True))
        for fig_num, ss_path, ss_caption in figure_refs:
            elems.append(_mk_image_paragraph(doc_part, ss_path))
            elems.append(_mk_caption(f'Figure {fig_num} - {ss_caption}', fig_num=fig_num))

    # Recommendations (prose paragraph)
    rec_text = _join_recommendations(recs) if recs else 'See detailed remediation guidance.'
    elems.append(_mkp_prefix('Recommendations: ', rec_text))

    # References (bold label, with hyperlinks)
    elems.append(_mkp('Normal', 'References:', bold=True))
    if refs:
        for ref in refs:
            elems.append(_mkp_ref(doc_part, 'ListParagraph', ref))
    else:
        cwe = f.get('cwe', '')
        if cwe:
            elems.append(_mkp_ref(doc_part, 'ListParagraph', cwe))

    return elems


def _mk_image_paragraph(doc_part, image_path):
    """Create a centered paragraph with an inline image."""
    p = OxmlElement('w:p')
    pPr = OxmlElement('w:pPr')
    jc = OxmlElement('w:jc')
    jc.set(qn('w:val'), 'center')
    pPr.append(jc)
    p.append(pPr)

    try:
        width = 4572000  # 5 inches in EMU
        rId, image = doc_part.get_or_add_image(image_path)
        px_w, px_h = image.px_width, image.px_height
        if px_w > 0:
            cy = int(width * px_h / px_w)
        else:
            cy = int(width * 0.75)

        inline = _make_inline(rId, width, cy, image_path)
        r = OxmlElement('w:r')
        drawing = OxmlElement('w:drawing')
        drawing.append(inline)
        r.append(drawing)
        p.append(r)
    except Exception as e:
        print(f'       WARNING: Failed to embed image {os.path.basename(image_path)}: {e}')
        r = OxmlElement('w:r')
        t = OxmlElement('w:t')
        t.text = f'[Screenshot: {os.path.basename(image_path)}]'
        t.set(qn('xml:space'), 'preserve')
        r.append(t)
        p.append(r)

    return p


def _make_inline(rId, cx, cy, image_path):
    """Build a wp:inline element for an image."""
    inline = OxmlElement('wp:inline')
    inline.set('distT', '0')
    inline.set('distB', '0')
    inline.set('distL', '0')
    inline.set('distR', '0')

    extent = OxmlElement('wp:extent')
    extent.set('cx', str(cx))
    extent.set('cy', str(cy))
    inline.append(extent)

    effect = OxmlElement('wp:effectExtent')
    effect.set('l', '0')
    effect.set('t', '0')
    effect.set('r', '0')
    effect.set('b', '0')
    inline.append(effect)

    docPr = OxmlElement('wp:docPr')
    docPr.set('id', str(abs(hash(image_path)) % 100000 + 1))
    docPr.set('name', os.path.basename(image_path))
    inline.append(docPr)

    cNvGraphicFramePr = OxmlElement('wp:cNvGraphicFramePr')
    graphicFrameLocks = OxmlElement('a:graphicFrameLocks')
    graphicFrameLocks.set('noChangeAspect', '1')
    cNvGraphicFramePr.append(graphicFrameLocks)
    inline.append(cNvGraphicFramePr)

    graphic = OxmlElement('a:graphic')
    graphicData = OxmlElement('a:graphicData')
    graphicData.set('uri', 'http://schemas.openxmlformats.org/drawingml/2006/picture')

    pic = OxmlElement('pic:pic')

    nvPicPr = OxmlElement('pic:nvPicPr')
    cNvPr = OxmlElement('pic:cNvPr')
    cNvPr.set('id', '0')
    cNvPr.set('name', os.path.basename(image_path))
    nvPicPr.append(cNvPr)
    cNvPicPr = OxmlElement('pic:cNvPicPr')
    nvPicPr.append(cNvPicPr)
    pic.append(nvPicPr)

    blipFill = OxmlElement('pic:blipFill')
    blip = OxmlElement('a:blip')
    blip.set(qn('r:embed'), rId)
    blipFill.append(blip)
    stretch = OxmlElement('a:stretch')
    fillRect = OxmlElement('a:fillRect')
    stretch.append(fillRect)
    blipFill.append(stretch)
    pic.append(blipFill)

    spPr = OxmlElement('pic:spPr')
    xfrm = OxmlElement('a:xfrm')
    off = OxmlElement('a:off')
    off.set('x', '0')
    off.set('y', '0')
    xfrm.append(off)
    ext_elem = OxmlElement('a:ext')
    ext_elem.set('cx', str(cx))
    ext_elem.set('cy', str(cy))
    xfrm.append(ext_elem)
    spPr.append(xfrm)
    prstGeom = OxmlElement('a:prstGeom')
    prstGeom.set('prst', 'rect')
    avLst = OxmlElement('a:avLst')
    prstGeom.append(avLst)
    spPr.append(prstGeom)
    pic.append(spPr)

    graphicData.append(pic)
    graphic.append(graphicData)
    inline.append(graphic)

    return inline


def _mk_caption(text, fig_num=None):
    """Create a Caption-styled paragraph. Bookmark wraps only 'Figure N' (label+number)."""
    p = OxmlElement('w:p')
    pPr = OxmlElement('w:pPr')
    ps = OxmlElement('w:pStyle')
    ps.set(qn('w:val'), 'Caption')
    pPr.append(ps)
    jc = OxmlElement('w:jc')
    jc.set(qn('w:val'), 'center')
    pPr.append(jc)
    p.append(pPr)
    if fig_num is not None:
        label = f'Figure {fig_num}'
        remainder = text[len(label):]
        bm_start = OxmlElement('w:bookmarkStart')
        bm_start.set(qn('w:id'), str(1000 + fig_num))
        bm_start.set(qn('w:name'), f'_RefFigure{fig_num}')
        p.append(bm_start)
        r1 = OxmlElement('w:r')
        t1 = OxmlElement('w:t')
        t1.text = label
        t1.set(qn('xml:space'), 'preserve')
        r1.append(t1)
        p.append(r1)
        bm_end = OxmlElement('w:bookmarkEnd')
        bm_end.set(qn('w:id'), str(1000 + fig_num))
        p.append(bm_end)
        if remainder:
            r2 = OxmlElement('w:r')
            t2 = OxmlElement('w:t')
            t2.text = remainder
            t2.set(qn('xml:space'), 'preserve')
            r2.append(t2)
            p.append(r2)
    else:
        r = OxmlElement('w:r')
        t = OxmlElement('w:t')
        t.text = text
        t.set(qn('xml:space'), 'preserve')
        r.append(t)
        p.append(r)
    return p


def _mk_crossref_run(fig_num):
    """Create runs for a REF field code that cross-references a figure bookmark."""
    bookmark_name = f'_RefFigure{fig_num}'
    display_text = f'Figure {fig_num}'
    runs = []
    r1 = OxmlElement('w:r')
    fld_begin = OxmlElement('w:fldChar')
    fld_begin.set(qn('w:fldCharType'), 'begin')
    r1.append(fld_begin)
    runs.append(r1)
    r2 = OxmlElement('w:r')
    instr = OxmlElement('w:instrText')
    instr.set(qn('xml:space'), 'preserve')
    instr.text = f' REF {bookmark_name} \\h '
    r2.append(instr)
    runs.append(r2)
    r3 = OxmlElement('w:r')
    fld_sep = OxmlElement('w:fldChar')
    fld_sep.set(qn('w:fldCharType'), 'separate')
    r3.append(fld_sep)
    runs.append(r3)
    r4 = OxmlElement('w:r')
    t = OxmlElement('w:t')
    t.text = display_text
    t.set(qn('xml:space'), 'preserve')
    r4.append(t)
    runs.append(r4)
    r5 = OxmlElement('w:r')
    fld_end = OxmlElement('w:fldChar')
    fld_end.set(qn('w:fldCharType'), 'end')
    r5.append(fld_end)
    runs.append(r5)
    return runs


def _mkp_desc_with_crossrefs(desc, fig_nums):
    """Build Description paragraph with cross-reference fields for figures."""
    p = OxmlElement('w:p')
    pPr = OxmlElement('w:pPr')
    ps = OxmlElement('w:pStyle')
    ps.set(qn('w:val'), 'Normal')
    pPr.append(ps)
    p.append(pPr)
    r1 = OxmlElement('w:r')
    rPr = OxmlElement('w:rPr')
    rPr.append(OxmlElement('w:b'))
    r1.append(rPr)
    t1 = OxmlElement('w:t')
    t1.text = 'Description: '
    t1.set(qn('xml:space'), 'preserve')
    r1.append(t1)
    p.append(r1)
    if not fig_nums:
        r2 = OxmlElement('w:r')
        t2 = OxmlElement('w:t')
        t2.text = desc
        t2.set(qn('xml:space'), 'preserve')
        r2.append(t2)
        p.append(r2)
    else:
        desc_clean = desc.rstrip('. ')
        r2 = OxmlElement('w:r')
        t2 = OxmlElement('w:t')
        t2.text = desc_clean + ', '
        t2.set(qn('xml:space'), 'preserve')
        r2.append(t2)
        p.append(r2)
        for i, fig_num in enumerate(fig_nums):
            if i > 0 and i < len(fig_nums) - 1:
                r_sep = OxmlElement('w:r')
                t_sep = OxmlElement('w:t')
                t_sep.text = ', '
                t_sep.set(qn('xml:space'), 'preserve')
                r_sep.append(t_sep)
                p.append(r_sep)
            elif i > 0 and i == len(fig_nums) - 1:
                r_sep = OxmlElement('w:r')
                t_sep = OxmlElement('w:t')
                t_sep.text = ' and '
                t_sep.set(qn('xml:space'), 'preserve')
                r_sep.append(t_sep)
                p.append(r_sep)
            for cr_run in _mk_crossref_run(fig_num):
                p.append(cr_run)
        r_end = OxmlElement('w:r')
        t_end = OxmlElement('w:t')
        t_end.text = '.'
        t_end.set(qn('xml:space'), 'preserve')
        r_end.append(t_end)
        p.append(r_end)
    return p


# ======================================================================
# CHART UPDATE
# ======================================================================
CHART_NS = {
    'c': 'http://schemas.openxmlformats.org/drawingml/2006/chart',
    'a': 'http://schemas.openxmlformats.org/drawingml/2006/main',
    'r': 'http://schemas.openxmlformats.org/officeDocument/2006/relationships',
}

for prefix, uri in CHART_NS.items():
    ET.register_namespace(prefix, uri)
ET.register_namespace('c16r2', 'http://schemas.microsoft.com/office/drawing/2015/06/chart')
ET.register_namespace('mc', 'http://schemas.openxmlformats.org/markup-compatibility/2006')
ET.register_namespace('c14', 'http://schemas.microsoft.com/office/drawing/2007/8/2/chart')
ET.register_namespace('c16', 'http://schemas.microsoft.com/office/drawing/2014/chart')
ET.register_namespace('c15', 'http://schemas.microsoft.com/office/drawing/2012/chart')
ET.register_namespace('c16r3', 'http://schemas.microsoft.com/office/drawing/2017/03/chart')


def _set_series_values(ser_elem, values_map):
    val = ser_elem.find('c:val', CHART_NS)
    if val is None:
        return
    num_cache = val.find('c:numRef/c:numCache', CHART_NS)
    if num_cache is None:
        return
    for pt in num_cache.findall('c:pt', CHART_NS):
        num_cache.remove(pt)
    pt_count = num_cache.find('c:ptCount', CHART_NS)
    max_idx = max(int(k) for k in values_map) if values_map else 0
    if pt_count is not None:
        pt_count.set('val', str(max_idx + 1))
    for idx in sorted(values_map, key=int):
        v = values_map[idx]
        if v == '0':
            continue
        pt = ET.SubElement(num_cache, f'{{{CHART_NS["c"]}}}pt')
        pt.set('idx', idx)
        ve = ET.SubElement(pt, f'{{{CHART_NS["c"]}}}v')
        ve.text = v


def _find_series_by_name(chart_root, name):
    for ser in chart_root.iter(f'{{{CHART_NS["c"]}}}ser'):
        tx = ser.find('c:tx', CHART_NS)
        if tx is not None:
            for v in tx.iter(f'{{{CHART_NS["c"]}}}v'):
                if v.text and v.text.strip() == name:
                    return ser
    return None


def update_charts(docx_path, findings):
    sev_counts = {}
    cat_sev = {}
    for f in findings:
        sev = f.get('final_severity', 'High')
        cat = f.get('vrc_category2', f.get('vrc_category', 'Application Level'))
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        if cat not in cat_sev:
            cat_sev[cat] = {}
        cat_sev[cat][sev] = cat_sev[cat].get(sev, 0) + 1

    n_crit = str(sev_counts.get('Critical', 0))
    n_high = str(sev_counts.get('High', 0))
    n_med = str(sev_counts.get('Medium', 0))
    n_low = str(sev_counts.get('Low', 0))

    tmp_path = docx_path + '.tmp'
    shutil.copy2(docx_path, tmp_path)

    with zipfile.ZipFile(tmp_path, 'r') as zin, \
         zipfile.ZipFile(docx_path, 'w', zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == 'word/charts/chart1.xml':
                data = _update_chart1(data, n_crit, n_high, n_med, n_low)
            elif item.filename == 'word/charts/chart2.xml':
                data = _update_chart2(data, n_crit, n_high, n_med, n_low)
            elif item.filename == 'word/charts/chart4.xml':
                data = _update_chart4(data, cat_sev)
            zout.writestr(item, data)

    Path(tmp_path).unlink()


def _update_chart1(data, n_crit, n_high, n_med, n_low):
    root = ET.fromstring(data)
    for ser in root.iter(f'{{{CHART_NS["c"]}}}ser'):
        _set_series_values(ser, {
            '0': n_crit, '1': n_high, '2': n_med, '3': n_low
        })
        break
    return ET.tostring(root, encoding='UTF-8', xml_declaration=True)


def _strip_chart2_categories(root, keep_indices=(0, 1)):
    """Remove Configuration Ass. (idx 2) and Architecture Ass. (idx 3) from chart2."""
    c_ns = CHART_NS['c']
    for ser in root.iter(f'{{{c_ns}}}ser'):
        for section_tag, cache_tag in [('c:cat', 'c:strRef/c:strCache'), ('c:val', 'c:numRef/c:numCache')]:
            section = ser.find(section_tag, CHART_NS)
            if section is None:
                continue
            cache = section.find(cache_tag, CHART_NS)
            if cache is None:
                continue
            pt_count = cache.find('c:ptCount', CHART_NS)
            if pt_count is not None:
                pt_count.set('val', str(len(keep_indices)))
            for pt in cache.findall('c:pt', CHART_NS):
                idx = int(pt.get('idx', '-1'))
                if idx not in keep_indices:
                    cache.remove(pt)
                else:
                    pt.set('idx', str(keep_indices.index(idx)))


def _update_chart2(data, n_crit, n_high, n_med, n_low):
    root = ET.fromstring(data)
    _strip_chart2_categories(root, keep_indices=(0, 1))
    mapping = {
        'Critical': {'0': n_crit, '1': '0'},
        'High':     {'0': n_high, '1': '0'},
        'Medium':   {'0': n_med,  '1': '0'},
        'Low':      {'0': n_low,  '1': '0'},
    }
    for name, vals in mapping.items():
        ser = _find_series_by_name(root, name)
        if ser is not None:
            _set_series_values(ser, vals)
    return ET.tostring(root, encoding='UTF-8', xml_declaration=True)


CHART4_CATEGORIES = [
    'Other',
    'Components with known vulnerabilities',
    'Privilege',
    'Insufficient Logging and Monitoring',
    'Availability',
    'Data Exposure',
    'Cryptography',
    'Application Level',
    'Known Vulnerabilities',
    'Access Controls',
]


def _update_chart4(data, cat_sev):
    root = ET.fromstring(data)
    cat_idx = {c: str(i) for i, c in enumerate(CHART4_CATEGORIES)}
    for sev_name in ['Critical', 'High', 'Medium', 'Low', 'Informational']:
        ser = _find_series_by_name(root, sev_name)
        if ser is None:
            continue
        vals = {}
        for cat_name, sev_dict in cat_sev.items():
            idx = cat_idx.get(cat_name)
            if idx is not None and sev_name in sev_dict:
                vals[idx] = str(sev_dict[sev_name])
        _set_series_values(ser, vals)
    return ET.tostring(root, encoding='UTF-8', xml_declaration=True)


# ======================================================================
# TOC + PAGE COUNT UPDATE (FIX #7)
# ======================================================================
def _estimate_page_count(docx_xml_bytes):
    """Estimate page count from page breaks + front matter."""
    xml_str = docx_xml_bytes.decode('utf-8') if isinstance(docx_xml_bytes, bytes) else docx_xml_bytes
    page_breaks = len(re.findall(r'w:type="page"', xml_str))
    section_breaks = len(re.findall(r'<w:sectPr', xml_str))
    return page_breaks + section_breaks + 2


def _update_numpages_cache(xml_bytes, page_count):
    """Update cached NUMPAGES display value in document XML."""
    xml_str = xml_bytes.decode('utf-8') if isinstance(xml_bytes, bytes) else xml_bytes
    updated = re.sub(
        r'(NUMPAGES[^"]*">\s*<w:r[^>]*>\s*(?:<w:rPr>.*?</w:rPr>\s*)?<w:t[^>]*>)\d+(</w:t>)',
        rf'\g<1>{page_count}\2',
        xml_str,
        flags=re.DOTALL
    )
    return updated.encode('utf-8') if isinstance(xml_bytes, bytes) else updated


def _mark_toc_dirty(docx_path):
    """Set updateFields=true and update NUMPAGES cached value."""
    tmp_path = docx_path + '.tmp2'
    shutil.copy2(docx_path, tmp_path)

    settings_ns = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
    ET.register_namespace('w', settings_ns)
    ET.register_namespace('m', 'http://schemas.openxmlformats.org/officeDocument/2006/math')
    ET.register_namespace('r', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships')
    ET.register_namespace('sl', 'http://schemas.openxmlformats.org/schemaLibrary/2006/main')
    ET.register_namespace('o', 'urn:schemas-microsoft-com:office:office')
    ET.register_namespace('v', 'urn:schemas-microsoft-com:vml')
    ET.register_namespace('w10', 'urn:schemas-microsoft-com:office:word')
    ET.register_namespace('w14', 'http://schemas.microsoft.com/office/word/2010/wordml')
    ET.register_namespace('w15', 'http://schemas.microsoft.com/office/word/2012/wordml')
    ET.register_namespace('w16cex', 'http://schemas.microsoft.com/office/word/2018/wordml/cex')
    ET.register_namespace('w16cid', 'http://schemas.microsoft.com/office/word/2016/wordml/cid')
    ET.register_namespace('w16', 'http://schemas.microsoft.com/office/word/2018/wordml')
    ET.register_namespace('w16sdtdh', 'http://schemas.microsoft.com/office/word/2020/wordml/sdtdatahash')
    ET.register_namespace('w16se', 'http://schemas.microsoft.com/office/word/2015/wordml/symex')

    with zipfile.ZipFile(tmp_path, 'r') as zin, \
         zipfile.ZipFile(docx_path, 'w', zipfile.ZIP_DEFLATED) as zout:
        doc_xml = None
        for item in zin.infolist():
            data = zin.read(item.filename)

            if item.filename == 'word/settings.xml':
                root = ET.fromstring(data)
                ns = {'w': settings_ns}
                existing = root.find('w:updateFields', ns)
                if existing is not None:
                    existing.set(f'{{{settings_ns}}}val', 'true')
                else:
                    uf = ET.SubElement(root, f'{{{settings_ns}}}updateFields')
                    uf.set(f'{{{settings_ns}}}val', 'true')
                data = ET.tostring(root, encoding='UTF-8', xml_declaration=True)

            elif item.filename == 'word/document.xml':
                page_count = _estimate_page_count(data)
                data = _update_numpages_cache(data, page_count)
                print(f'       NUMPAGES cached value updated to: {page_count}')

            zout.writestr(item, data)

    Path(tmp_path).unlink()


# ======================================================================
# VULN-ID MAPPING
# ======================================================================
_cached_id_map = None
_cached_heading_map = None

def _get_vuln_id_map():
    """Parse summary table for VULN-ID -> title mapping.
    Only accept rows where the title column is >20 chars to filter out
    the Recommended Severity Overrides table at the bottom of the VRC file."""
    global _cached_id_map
    if _cached_id_map is not None:
        return _cached_id_map
    _cached_id_map = {}
    try:
        text = Path(VRC_FILE).read_text(encoding='utf-8')
        for line in text.split('\n'):
            m = re.match(r'\|\s*(VULN-\d+)\s*\|\s*(.+?)\s*\|', line)
            if m:
                vuln_id = m.group(1)
                title = m.group(2).strip()
                # Only accept real titles (>20 chars), not severity words from overrides table
                if len(title) > 20:
                    _cached_id_map[vuln_id] = title
    except Exception:
        pass
    return _cached_id_map


def _get_heading_map():
    """Parse ### VULN-XXX: headings for a shorter-title mapping."""
    global _cached_heading_map
    if _cached_heading_map is not None:
        return _cached_heading_map
    _cached_heading_map = {}
    try:
        text = Path(VRC_FILE).read_text(encoding='utf-8')
        for m in re.finditer(r'###\s+(VULN-\d+):\s*(.+)', text):
            _cached_heading_map[m.group(1)] = m.group(2).strip()
    except Exception:
        pass
    return _cached_heading_map


def _find_original_id(finding):
    """Map a parsed finding back to its original VULN-XXX ID."""
    title = finding.get('title', '')
    if not title:
        return ''

    # 1. Exact match against summary table titles
    _id_map = _get_vuln_id_map()
    for vuln_id, vuln_title in _id_map.items():
        if vuln_title == title:
            return vuln_id

    # 2. Check if finding title contains a section heading title (or vice versa)
    _h_map = _get_heading_map()
    for vuln_id, heading_title in _h_map.items():
        if heading_title in title or title.startswith(heading_title[:25]):
            return vuln_id

    # 3. Fuzzy: first 20 chars match
    for vuln_id, vuln_title in _id_map.items():
        if vuln_title[:20].lower() == title[:20].lower():
            return vuln_id

    # 4. Significant word overlap (>=3 distinctive words)
    title_words = set(title.lower().split())
    stop_words = {'the', 'a', 'an', 'and', 'or', 'via', 'in', 'on', 'to', 'for',
                  'of', 'with', 'by', 'all', 'allows', 'enables', 'due', 'is', 'not'}
    for vuln_id, vuln_title in _id_map.items():
        vt_words = set(vuln_title.lower().split())
        overlap = (title_words & vt_words) - stop_words
        if len(overlap) >= 3:
            return vuln_id

    return ''


# ======================================================================
# MAIN
# ======================================================================
def main():
    global _figure_counter

    print('=' * 60)
    print('Euronext DOCX Report Generator (Template-based)')
    print(f'Assessment: {TARGET} | Type: {ASSESSMENT_TYPE}')
    print('=' * 60)

    STEPS = 16
    step = 0

    step += 1
    print(f'\n[{step}/{STEPS}] Loading template...')
    doc = Document(TEMPLATE)

    step += 1
    print(f'[{step}/{STEPS}] Parsing VRC findings...')
    findings = parse_findings(VRC_FILE)
    print(f'       Parsed {len(findings)} findings')

    sev_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
    findings.sort(key=lambda f: sev_order.get(f.get('final_severity', 'High'), 1))

    jira_map = _load_jira_mapping(JIRA_MAPPING_FILE)
    if jira_map:
        print(f'       Loaded Jira mapping: {len(jira_map)} entries')
    for i, f in enumerate(findings, 1):
        orig_id = _find_original_id(f)
        f['_original_id'] = orig_id
        if jira_map and orig_id in jira_map:
            f['vul_id'] = jira_map[orig_id]
        else:
            f['vul_id'] = f'VUL-{i:05d}'

    counts = {}
    for f in findings:
        s = f.get('final_severity', 'High')
        counts[s] = counts.get(s, 0) + 1
    total = len(findings)
    n_crit = counts.get('Critical', 0)
    n_high = counts.get('High', 0)
    n_med = counts.get('Medium', 0)
    n_low = counts.get('Low', 0)
    print(f'       Critical: {n_crit}, High: {n_high}, Medium: {n_med}, Low: {n_low}')

    meta_template = copy.deepcopy(doc.tables[9]._tbl)
    doc.core_properties.title = f'{TARGET} Security Assessment'

    step += 1
    print(f'[{step}/{STEPS}] Replacing placeholders...')
    posture = {'blackbox': 'black-box', 'greybox': 'grey-box', 'whitebox': 'white-box'}
    # FIX #1: Cover page shows APP_ID only
    _rep_all(doc, 'APP-XXXXX / CI-XXXXXXX', APP_ID)
    _rep_all(doc, '<TARGET>', TARGET)
    _rep_all(doc, 'XXXXXXXXX', REPORT_ID)
    _rep_all(doc, 'APP-XXXXX', APP_ID)
    _rep_all(doc, '<Tester Name>', TESTER)
    _rep_all(doc, '[tester]@euronext.com', EMAIL)
    _rep_all(doc, '[tester]', EMAIL.split('@')[0])
    _rep_all(doc, '[START_DATE]', DATE_START)
    _rep_all(doc, '[END_DATE]', DATE_END)
    _rep_all(doc, '[white-box/grey-box/black-box]', posture.get(ASSESSMENT_TYPE, 'black-box'))

    step += 1
    print(f'[{step}/{STEPS}] Filling severity counts and summaries...')
    replace_counts(doc, findings, total, n_crit, n_high, n_med, n_low)

    doc_history = doc.tables[1]
    if len(doc_history.rows) > 1:
        doc_history.rows[1].cells[1].text = DATE_START
        doc_history.rows[1].cells[2].text = TESTER
    format_table_cells(doc_history)

    step += 1
    print(f'[{step}/{STEPS}] Filling tables...')
    tables = doc.tables
    fill_mgmt_summary(tables[3], findings)
    fill_pentest_overview(tables[4], findings, doc.part)
    if ASSESSMENT_TYPE in ('blackbox', 'greybox'):
        clear_table_warning(tables[5], 'Source Code Review not performed -- Black-box Penetration Test only')
        clear_table_warning(tables[6], 'Configuration Assessment not performed -- Black-box Penetration Test only')
    fill_credentials_blackbox(tables[7])

    for ti in [1, 3, 4, 5, 6, 7, 8]:
        if ti < len(tables):
            format_table_cells(tables[ti])

    bold_severity_column(tables[3])
    bold_severity_column(tables[4])

    step += 1
    print(f'[{step}/{STEPS}] Fixing Management Summary (bullets, date colour)...')
    fix_mgmt_summary_bullets(doc, ASSESSMENT_TYPE)
    fix_date_red(doc)

    step += 1
    print(f'[{step}/{STEPS}] Attempting screenshot capture...')
    screenshot_path = os.path.join(ASSESSMENT_DIR, 'deliverables/app_screenshot.png')
    screenshot_ok = False
    if os.path.exists(screenshot_path) and os.path.getsize(screenshot_path) > 0:
        screenshot_ok = replace_screenshot_placeholder(doc, screenshot_path)
        if screenshot_ok:
            print('       Existing screenshot found and inserted.')
    if not screenshot_ok:
        if capture_screenshot(TARGET_URL, screenshot_path):
            screenshot_ok = replace_screenshot_placeholder(doc, screenshot_path)
            if screenshot_ok:
                print('       Screenshot captured and inserted.')
            else:
                print('       Screenshot captured but placeholder not found.')
        else:
            print('       Target not reachable or screenshot tools unavailable.')

    step += 1
    print(f'[{step}/{STEPS}] Adding warnings / cleaning placeholders...')
    add_warnings(doc, skip_screenshot=screenshot_ok)
    remove_warning_paragraph(doc, 'Multi-assessment type graph not applicable')
    remove_warning_paragraph(doc, 'Only Penetration Testing section applicable')

    step += 1
    print(f'[{step}/{STEPS}] Removing inapplicable sections for {ASSESSMENT_TYPE}...')
    remove_blackbox_sections(doc, ASSESSMENT_TYPE)
    if ASSESSMENT_TYPE in ('blackbox', 'greybox'):
        remove_post_cleanup_if_empty(doc)

    step += 1
    print(f'[{step}/{STEPS}] Fixing Scope section (6.1, 6.2)...')
    fix_adopted_posture(doc, ASSESSMENT_TYPE)
    fix_environment_and_code(doc, ASSESSMENT_TYPE)

    step += 1
    print(f'[{step}/{STEPS}] Rebuilding findings section with {len(findings)} findings...')
    rebuild_findings(doc, findings, meta_template)
    print(f'       Figure counter ended at: {_figure_counter - 1}')

    step += 1
    print(f'[{step}/{STEPS}] Removing empty trailing sections (Improvements, Appendix)...')
    remove_empty_trailing_sections(doc)

    step += 1
    print(f'[{step}/{STEPS}] Fixing Technical Summary dates...')
    _rep_all(doc, '26/08/2024', DATE_START)
    _rep_all(doc, '29/08/2024', DATE_REPORT)

    # FIX #6: Clean orphaned page breaks
    removed_breaks = clean_orphaned_page_breaks(doc)
    if removed_breaks:
        print(f'       Cleaned {removed_breaks} orphaned page breaks.')

    out = Path(OUTPUT)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out))
    print(f'\n       Saved: {OUTPUT}')

    step += 1
    print(f'[{step}/{STEPS}] Updating charts with actual severity data...')
    update_charts(str(out), findings)

    # FIX #7: TOC + NUMPAGES
    step += 1
    print(f'[{step}/{STEPS}] Triggering TOC/NUMPAGES update field...')
    _mark_toc_dirty(str(out))

    print(f'\nReport saved: {OUTPUT}')
    print('NOTE: Open in Word -- TOC and page count will update automatically.')

    print(f'\n{"=" * 60}')
    print('FINDING SUMMARY')
    print(f'{"=" * 60}')
    for f in findings:
        sev = f.get('final_severity', '?')
        orig = f.get('_original_id', '?')
        print(f'  {f["vul_id"]} ({orig}) [{sev:8s}] {f.get("title", "?")}')


if __name__ == '__main__':
    main()
