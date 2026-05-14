---
name: hashcat-john-guide
description: Hashcat attack modes (dictionary, combinator, mask, hybrid, rule-based), hash type identification (-m modes), John the Ripper rules, custom wordlist generation (CeWL, CUPP, Mentalist), GPU optimization, distributed cracking, common hash formats. Use when cracking password hashes with Hashcat or John the Ripper.
---

# Hashcat and John the Ripper Guide

## Purpose

Provide comprehensive guidance for password hash cracking using Hashcat and John the Ripper during penetration testing engagements. Covers hash identification, attack mode selection, mask and rule creation, custom wordlist generation, GPU optimization, and distributed cracking. Enables penetration testers to efficiently crack password hashes recovered from compromised systems and demonstrate password policy weaknesses.

## Prerequisites

- Hashcat installed (latest version with GPU support)
- John the Ripper (Jumbo version recommended) installed
- GPU drivers installed (NVIDIA CUDA or AMD ROCm for Hashcat)
- Wordlists: RockYou, SecLists passwords, custom wordlists
- Hash samples recovered from authorized penetration testing
- Sufficient disk space for wordlists and potfile storage
- Written authorization for password cracking activities

## Core Workflow

### Phase 1 - Hash Identification and Preparation

1. Identify hash type from format and context
2. Determine correct Hashcat mode or John format
3. Prepare hash files in the correct format
4. Verify hash validity before cracking

```bash
# Hash identification tools
hashid 'HASH_VALUE'
hashid -m 'HASH_VALUE'    # Show Hashcat mode
hashid -j 'HASH_VALUE'    # Show John format

# hash-identifier (alternative)
hash-identifier

# Common hash formats and Hashcat modes:

# NTLM (Windows)
# Format: 32 hex characters
# Example: b4b9b02e6f09a9bd760f388b67351e2b
# Hashcat: -m 1000
# John: --format=nt

# NTLMv2 (network capture)
# Format: user::domain:challenge:response:blob
# Hashcat: -m 5600
# John: --format=netntlmv2

# MD5
# Format: 32 hex characters
# Example: 5f4dcc3b5aa765d61d8327deb882cf99
# Hashcat: -m 0
# John: --format=raw-md5

# SHA-1
# Format: 40 hex characters
# Hashcat: -m 100
# John: --format=raw-sha1

# SHA-256
# Format: 64 hex characters
# Hashcat: -m 1400
# John: --format=raw-sha256

# SHA-512
# Format: 128 hex characters
# Hashcat: -m 1700
# John: --format=raw-sha512

# bcrypt
# Format: $2a$XX$...
# Hashcat: -m 3200
# John: --format=bcrypt

# Linux shadow (/etc/shadow)
# $1$ = MD5crypt    -> Hashcat -m 500,   John --format=md5crypt
# $5$ = SHA-256crypt -> Hashcat -m 7400, John --format=sha256crypt
# $6$ = SHA-512crypt -> Hashcat -m 1800, John --format=sha512crypt
# $y$ = yescrypt     -> Hashcat -m 28200, John --format=yescrypt

# Kerberos
# AS-REP ($krb5asrep$): Hashcat -m 18200
# TGS-REP ($krb5tgs$): Hashcat -m 13100 (RC4), -m 19600 (AES128), -m 19700 (AES256)

# MySQL
# mysql323:    Hashcat -m 200
# mysql-sha1:  Hashcat -m 300

# MSSQL
# mssql2000:   Hashcat -m 131
# mssql2005:   Hashcat -m 132
# mssql2012:   Hashcat -m 1731

# WPA/WPA2 (from .hccapx or .22000)
# PMKID:       Hashcat -m 22000
# WPA-PBKDF2:  Hashcat -m 22000

# Prepare hash file
echo 'b4b9b02e6f09a9bd760f388b67351e2b' > hashes.txt
# For user:hash format
echo 'admin:b4b9b02e6f09a9bd760f388b67351e2b' > hashes.txt
```

### Phase 2 - Hashcat Attack Modes

1. Start with dictionary attack for quick wins
2. Apply rule-based attacks for password variations
3. Use mask attacks for targeted patterns
4. Combine methods with hybrid attacks

```bash
# Attack modes:
# -a 0 = Dictionary (Straight)
# -a 1 = Combinator
# -a 3 = Mask (Brute-Force)
# -a 6 = Hybrid (Wordlist + Mask)
# -a 7 = Hybrid (Mask + Wordlist)
# -a 9 = Association

# Dictionary attack (most common starting point)
hashcat -m 1000 -a 0 hashes.txt /usr/share/wordlists/rockyou.txt

# Dictionary with rules
hashcat -m 1000 -a 0 hashes.txt rockyou.txt -r /usr/share/hashcat/rules/best64.rule
hashcat -m 1000 -a 0 hashes.txt rockyou.txt -r /usr/share/hashcat/rules/d3ad0ne.rule
hashcat -m 1000 -a 0 hashes.txt rockyou.txt -r /usr/share/hashcat/rules/OneRuleToRuleThemAll.rule

# Multiple rule files (applied sequentially)
hashcat -m 1000 -a 0 hashes.txt rockyou.txt \
  -r rule1.rule -r rule2.rule

# Combinator attack (combine two wordlists)
hashcat -m 1000 -a 1 hashes.txt wordlist1.txt wordlist2.txt

# Mask attack (brute force with pattern)
# ?l = lowercase, ?u = uppercase, ?d = digit, ?s = special
# ?a = all printable, ?b = all bytes
hashcat -m 1000 -a 3 hashes.txt '?u?l?l?l?l?l?d?d'       # Ullllldd
hashcat -m 1000 -a 3 hashes.txt '?u?l?l?l?l?l?l?d?d?s'    # Ulllllldd!
hashcat -m 1000 -a 3 hashes.txt 'Company?d?d?d?d'          # Company0000-9999

# Custom charset in mask
hashcat -m 1000 -a 3 hashes.txt -1 '?l?u' -2 '?d?s' '?1?1?1?1?2?2?2'

# Mask with increment (try all lengths)
hashcat -m 1000 -a 3 hashes.txt '?a?a?a?a?a?a?a?a' --increment --increment-min 4

# Hybrid: wordlist + mask (append)
hashcat -m 1000 -a 6 hashes.txt rockyou.txt '?d?d?d?d'    # word + 4 digits

# Hybrid: mask + wordlist (prepend)
hashcat -m 1000 -a 7 hashes.txt '?d?d?d?d' rockyou.txt    # 4 digits + word

# Common password patterns as masks:
# Season+Year:     ?u?l?l?l?l?l?d?d?d?d     (Summer2024)
# Month+Year:      ?u?l?l?l?l?l?l?l?d?d?d?d (December2024)
# Word+Digits:     company?d?d?d?d           (company1234)
# Digits+Special:  ?u?l?l?l?l?l?d?d?s        (Passwd01!)
```

### Phase 3 - Hashcat Rules

1. Understand rule syntax for password mutations
2. Apply built-in rule files for comprehensive coverage
3. Write custom rules for target-specific patterns
4. Optimize rule chains for efficiency

```bash
# Built-in rule files (located in /usr/share/hashcat/rules/):
# best64.rule         - Top 64 most effective rules (fast)
# rockyou-30000.rule  - 30,000 rules from RockYou analysis
# d3ad0ne.rule        - Comprehensive rule set
# dive.rule           - Large rule set
# toggles1-5.rule     - Case toggling rules
# OneRuleToRuleThemAll.rule - Community-curated best rules

# Rule syntax:
# :   = Do nothing (passthrough)
# l   = Lowercase all
# u   = Uppercase all
# c   = Capitalize first, lowercase rest
# C   = Lowercase first, uppercase rest
# t   = Toggle case of all
# TN  = Toggle case at position N
# r   = Reverse word
# d   = Duplicate word
# $X  = Append character X
# ^X  = Prepend character X
# [   = Delete first character
# ]   = Delete last character
# sXY = Replace X with Y
# @X  = Remove all instances of X
# iNX = Insert character X at position N

# Custom rule file examples:
# Save as custom.rule

# Capitalize and append common suffixes
# c $1
# c $!
# c $1 $2 $3
# c $2 $0 $2 $4
# c $2 $0 $2 $5
# c $!
# c $@

# Leet speak substitutions
# sa@ so0 se3 si1 ss$ st7
# sa4 so0 se3 si! ss5 st+

# Common mutations
# $! $@ $# $$ $% $& $*
# ^1 ^2 ^3
# c $1 $!
# c $2 $0 $2 $4 $!

# Generate rules from known passwords
hashcat -m 1000 hashes.txt -a 0 wordlist.txt --debug-mode=1 \
  --debug-file=found_rules.txt

# Apply custom rules
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -r custom.rule
```

### Phase 4 - John the Ripper Usage

1. Run John with automatic format detection
2. Apply wordlist and rules for systematic cracking
3. Use John-specific features (incremental, external modes)
4. Manage cracked passwords and session recovery

```bash
# Basic John the Ripper usage:

# Automatic detection and cracking
john hashes.txt

# Specify format
john --format=nt hashes.txt
john --format=raw-md5 hashes.txt
john --format=sha512crypt hashes.txt

# Wordlist mode
john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt

# Wordlist with rules
john --wordlist=rockyou.txt --rules=All hashes.txt
john --wordlist=rockyou.txt --rules=Jumbo hashes.txt
john --wordlist=rockyou.txt --rules=KoreLogic hashes.txt

# Incremental mode (brute force)
john --incremental hashes.txt
john --incremental=Digits hashes.txt       # Digits only
john --incremental=Alpha hashes.txt        # Letters only
john --incremental=LowerNum hashes.txt     # Lowercase + digits

# Single crack mode (uses username info)
john --single hashes.txt

# External mode (custom C functions)
john --external=Filter_Alpha hashes.txt

# Show cracked passwords
john --show hashes.txt
john --show --format=nt hashes.txt

# Session management
john --session=engagement1 --wordlist=rockyou.txt hashes.txt
john --restore=engagement1    # Resume interrupted session

# Fork for multiple CPU cores
john --fork=8 --wordlist=rockyou.txt hashes.txt

# Pipe mode
cat wordlist.txt | john --pipe --format=nt hashes.txt

# John rule syntax (similar but different from Hashcat):
# Configuration in john.conf
# [List.Rules:Custom]
# Az"[0-9][0-9]"          - Append two digits
# c                        - Capitalize
# l                        - Lowercase
# u                        - Uppercase
# $[!@#$%]                - Append special character
# ^[0-9]                   - Prepend digit
# ss$                      - Replace s with $
# sa@                      - Replace a with @

# Use custom rules
john --wordlist=rockyou.txt --rules=Custom hashes.txt

# Convert between Hashcat and John formats
# ntlm: same hex format, different mode specification
# WPA: different capture file formats

# List supported formats
john --list=formats
john --list=formats | grep -i ntlm
```

### Phase 5 - Custom Wordlist Generation

1. Generate target-specific wordlists from public information
2. Use CeWL for website content scraping
3. Create password profiles with CUPP
4. Build pattern-based wordlists

```bash
# CeWL - Custom Word List Generator
# Scrape words from target website
cewl https://target.com -d 3 -m 5 -w target_words.txt

# CeWL with email extraction
cewl https://target.com -d 3 -m 5 -e --email_file emails.txt -w words.txt

# CeWL with authentication
cewl https://target.com -d 3 -m 5 \
  --auth_type basic --auth_user admin --auth_pass password \
  -w words.txt

# CUPP - Common User Passwords Profiler
cupp -i    # Interactive mode (asks about target)
# Enter: name, nickname, birthdate, partner info, pet names, company
# Generates personalized wordlist

# Mentalist (GUI wordlist generator)
# Provides rule chains and pattern-based generation

# Custom pattern generation with Hashcat
# Generate all 8-character passwords matching pattern
hashcat -m 1000 -a 3 hashes.txt 'Company?d?d?d?d' -o cracked.txt

# Python wordlist generation
python3 -c "
months = ['January','February','March','April','May','June',
          'July','August','September','October','November','December']
years = range(2020, 2027)
specials = ['!','@','#','$','%','&','*']
company = 'TargetCorp'

for m in months:
    for y in years:
        print(f'{m}{y}')
        for s in specials:
            print(f'{m}{y}{s}')
            print(f'{company}{y}{s}')
print()
for y in years:
    print(f'{company}{y}')
    for s in specials:
        print(f'{company}{y}{s}')
" > custom_passwords.txt

# Combine and deduplicate
cat rockyou.txt custom_passwords.txt target_words.txt | sort -u > combined.txt

# kwprocessor - keyboard walk generator
kwp basechars/full.base keymaps/en-us.keymap routes/2-to-16-max-3-direction-changes.route > keyboard_walks.txt

# Princeprocessor - PRINCE algorithm wordlist generator
pp64.bin < wordlist.txt > prince_output.txt
```

### Phase 6 - GPU Optimization and Performance Tuning

1. Configure GPU devices and workload profiles
2. Optimize kernel parameters for hash types
3. Monitor temperature and performance
4. Manage multiple GPU configurations

```bash
# GPU device information
hashcat -I                    # Show device info
hashcat -b                    # Benchmark all hash types
hashcat -b -m 1000            # Benchmark specific hash type

# Device selection
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -d 1       # Use device 1
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -d 1,2     # Use devices 1 and 2
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -D 1       # CPU only
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -D 2       # GPU only

# Workload profiles
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -w 1   # Low (desktop use)
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -w 2   # Default
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -w 3   # High performance
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -w 4   # Nightmare (max GPU)

# Temperature management
hashcat -m 1000 -a 0 hashes.txt wordlist.txt --hwmon-temp-abort=90

# Kernel optimization
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -O   # Optimized kernels (max 32 chars)
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -S   # Slow candidates (for markov)

# Session management
hashcat -m 1000 -a 0 hashes.txt wordlist.txt --session=eng1
hashcat --session=eng1 --restore      # Resume session
hashcat --session=eng1 --show         # Show cracked from session

# Output management
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -o cracked.txt        # Output file
hashcat -m 1000 -a 0 hashes.txt wordlist.txt --outfile-format=2    # Plain only
# Format: 1=hash:plain, 2=plain, 3=hex_plain, 4=crack_pos

# Potfile management
hashcat -m 1000 -a 0 hashes.txt wordlist.txt --potfile-path=engagement.pot
hashcat -m 1000 --show hashes.txt --potfile-path=engagement.pot

# Performance estimates
# Approximate speeds (single RTX 4090):
# NTLM (-m 1000):      ~150 GH/s
# MD5 (-m 0):           ~75 GH/s
# SHA-1 (-m 100):       ~25 GH/s
# SHA-256 (-m 1400):    ~10 GH/s
# bcrypt (-m 3200):     ~180 KH/s
# SHA-512crypt (-m 1800): ~2.5 MH/s
# Kerberos TGS (-m 13100): ~1.5 GH/s
```

### Phase 7 - Reporting and Password Analysis

1. Analyze cracked passwords for patterns and policy compliance
2. Generate password strength statistics
3. Document cracking methodology and results
4. Provide remediation recommendations

```bash
# Extract cracked passwords
hashcat -m 1000 --show hashes.txt > cracked_results.txt
john --show hashes.txt > cracked_results.txt

# Password analysis with PACK (Password Analysis and Cracking Kit)
# Generate statistics
python3 statsgen.py cracked_passwords.txt -o stats.html

# Generate masks from cracked passwords
python3 maskgen.py cracked_passwords.txt -o generated_masks.hcmask

# Password policy analysis:
# Count passwords by length
awk '{print length}' cracked_passwords.txt | sort -n | uniq -c | sort -rn

# Count passwords matching patterns
grep -cP '^[A-Z][a-z]+[0-9]+[!@#$%]$' cracked_passwords.txt
grep -cP '^.{8}$' cracked_passwords.txt       # Exactly 8 chars (minimum?)
grep -cP '^[a-z]+$' cracked_passwords.txt     # Lowercase only
grep -cP '^[0-9]+$' cracked_passwords.txt     # Digits only

# Report metrics:
# - Total hashes captured: X
# - Total hashes cracked: Y (Z%)
# - Time to crack: [breakdown by method]
# - Password length distribution
# - Character class analysis
# - Top 10 most common passwords
# - Passwords matching company/seasonal patterns
# - Passwords meeting vs. failing current policy
# - Percentage crackable within [1 hour, 1 day, 1 week]
```

## Quick Reference

| Item | Detail |
|------|--------|
| Hashcat Dictionary | `hashcat -m MODE -a 0 hashes.txt wordlist.txt` |
| Hashcat Rules | `-r /usr/share/hashcat/rules/best64.rule` |
| Hashcat Mask | `hashcat -m MODE -a 3 hashes.txt '?u?l?l?l?d?d?s'` |
| Hashcat Hybrid | `hashcat -m MODE -a 6 hashes.txt wordlist.txt '?d?d'` |
| NTLM Mode | `-m 1000` |
| NTLMv2 Mode | `-m 5600` |
| Kerberoast Mode | `-m 13100` (RC4), `-m 19700` (AES256) |
| AS-REP Roast | `-m 18200` |
| bcrypt Mode | `-m 3200` |
| John Basic | `john --wordlist=rockyou.txt hashes.txt` |
| John Show | `john --show hashes.txt` |
| Hash Identify | `hashid -m 'HASH'` or `hash-identifier` |
| CeWL Wordlist | `cewl URL -d 3 -m 5 -w words.txt` |
| CUPP Profile | `cupp -i` (interactive) |
| Best Rules | `OneRuleToRuleThemAll.rule`, `best64.rule`, `d3ad0ne.rule` |

## Constraints

- Only crack hashes obtained through authorized penetration testing activities
- Never crack hashes from systems outside the engagement scope
- Store cracked passwords in encrypted containers; never in plaintext on shared systems
- Delete all hash files and cracked results after engagement reporting is complete
- Never use cracked passwords for purposes beyond the authorized engagement
- GPU cracking generates significant heat and power; monitor hardware temperatures
- Respect rate limits and system resources on shared cracking infrastructure
- Report cracked passwords to the client promptly, especially for privileged accounts
- Do not distribute or share password hash files outside the engagement team
- Follow responsible disclosure if cracked passwords reveal active compromise indicators
