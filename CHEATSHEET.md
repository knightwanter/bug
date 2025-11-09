# Bug Bounty Scanner - Command Reference Cheatsheet

## Installation (First Time Only)

```bash
# Automated installation
chmod +x install.sh
./install.sh

# Manual installation
pip install -r requirements.txt
chmod +x bug_bounty_scanner.py
mkdir -p reports scans audit_logs

# Verify installation
python3 verify_installation.py
```

---

## Basic Commands

### Minimal Scan
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15"
```

### Get Help
```bash
python3 bug_bounty_scanner.py --help
```

### Passive Only (Fastest)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15" \
  --passive-only
```

---

## Common Scenarios

### 1. Single Domain - Full Scan
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "John Doe" \
  --auth-date "2024-01-15"
```

### 2. Multiple Subdomains
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --allow api.example.com staging.example.com app.example.com
```

### 3. With Exclusions
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "QA Team" \
  --auth-date "2024-01-15" \
  --deny internal.example.com admin.example.com database.example.com
```

### 4. With Credentials (Authenticated Scan)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Tester" \
  --auth-date "2024-01-15" \
  --username "testuser@example.com" \
  --password "TemporaryPassword123"
```

### 5. Fast Scan (High Rate Limit)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15" \
  --rate-limit 20 \
  --threads 50
```

### 6. Slow/Stealth Scan (Low Rate Limit)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15" \
  --rate-limit 1 \
  --threads 2 \
  --timeout 60
```

### 7. Custom Output Directory
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15" \
  --output-dir /custom/path/reports
```

### 8. Long-Timeout (Slow Networks)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15" \
  --timeout 60
```

---

## Advanced Parameters

### Rate Limiting Examples
```bash
--rate-limit 1      # 1 request/second (slowest)
--rate-limit 5      # 5 requests/second (default)
--rate-limit 10     # 10 requests/second (faster)
--rate-limit 50     # 50 requests/second (aggressive)
```

### Concurrency Examples
```bash
--threads 2         # 2 concurrent threads (conservative)
--threads 10        # 10 concurrent threads (default)
--threads 50        # 50 concurrent threads (aggressive)
--threads 100       # 100 concurrent threads (max)
```

### Timeout Examples
```bash
--timeout 10        # 10 seconds (fast networks)
--timeout 30        # 30 seconds (default)
--timeout 60        # 60 seconds (slow networks)
--timeout 120       # 120 seconds (very slow networks)
```

### Scope Control
```bash
# Include only specific domains
--allow domain1.com domain2.com domain3.com

# Exclude sensitive domains
--deny internal.example.com admin.example.com

# Combined
--allow api.example.com \
--deny api-internal.example.com
```

---

## Authorization Arguments (Required)

```bash
--authorized-by "Name or Email"  # Who authorized the test
--auth-date "YYYY-MM-DD"         # Date of authorization
```

### Example Authorization
```bash
--authorized-by "John Smith <john@example.com>" \
--auth-date "2024-01-15"

--authorized-by "Security Team" \
--auth-date "2024-01-15"

--authorized-by "Jane Doe" \
--auth-date "2024-01-15"
```

---

## Complete Command Examples

### Small Business - Single Domain
```bash
python3 bug_bounty_scanner.py acme.com \
  --authorized-by "Owner" \
  --auth-date "2024-01-15"
```

### Medium Business - Multiple Subdomains
```bash
python3 bug_bounty_scanner.py acme.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --allow api.acme.com app.acme.com staging.acme.com \
  --deny internal.acme.com admin.acme.com
```

### Enterprise - Aggressive Scan
```bash
python3 bug_bounty_scanner.py enterprise.com \
  --authorized-by "CISO Office" \
  --auth-date "2024-01-15" \
  --allow api.enterprise.com app.enterprise.com cdn.enterprise.com \
  --rate-limit 20 \
  --threads 50
```

### Development/Testing Environment
```bash
python3 bug_bounty_scanner.py staging-app.internal \
  --authorized-by "Dev Team" \
  --auth-date "2024-01-15" \
  --username "devuser" \
  --password "DevPassword123" \
  --rate-limit 50 \
  --threads 100
```

### Compliance/Legal Review - Slow Scan
```bash
python3 bug_bounty_scanner.py compliant-app.com \
  --authorized-by "Legal Department" \
  --auth-date "2024-01-15" \
  --passive-only \
  --rate-limit 1 \
  --threads 2
```

---

## Understanding Output

### During Scan
```
[INFO] Phase 1: Passive reconnaissance...
[INFO] Phase 2: Subdomain enumeration...
[INFO] Found subdomain: api.example.com
[INFO] Phase 3: Service discovery...
[INFO] Port open: example.com:80
[INFO] Port open: example.com:443
[INFO] Phase 4: Web vulnerability scanning...
[WARNING] SQLi found: http://example.com/api
[INFO] Scan completed successfully
```

### After Scan
```
Scan completed!
Total findings: 15

Reports:
  - JSON: reports/550e8400-e29b/report.json
  - HTML: reports/550e8400-e29b/report.html
  - SARIF: reports/550e8400-e29b/report.sarif
  - CSV: reports/550e8400-e29b/report.csv

Audit trail: audit_logs/audit_550e8400-e29b.jsonl
```

---

## Viewing Reports

### HTML Report (Easiest)
```bash
firefox reports/[SCAN_ID]/report.html
google-chrome reports/[SCAN_ID]/report.html
```

### JSON Report (Full Data)
```bash
# View entire report
cat reports/[SCAN_ID]/report.json | jq .

# Get only critical findings
jq '.findings[] | select(.severity=="Critical")' reports/[SCAN_ID]/report.json

# Count findings by type
jq '[.findings[].type] | group_by(.) | map({type: .[0], count: length})' reports/[SCAN_ID]/report.json
```

### CSV Report (Spreadsheet)
```bash
# Open in Excel/LibreOffice
libreoffice reports/[SCAN_ID]/report.csv

# View in terminal
cat reports/[SCAN_ID]/report.csv
```

### Audit Trail (Compliance)
```bash
# View audit log
cat audit_logs/audit_[SCAN_ID].jsonl | jq .

# Pretty print
cat audit_logs/audit_[SCAN_ID].jsonl | jq . | less
```

---

## Workflow Examples

### Weekly Scan Routine
```bash
#!/bin/bash
DOMAIN="example.com"
DATE=$(date +%Y-%m-%d)

python3 bug_bounty_scanner.py $DOMAIN \
  --authorized-by "Security Team" \
  --auth-date "$DATE"

# Open report
firefox reports/*/report.html
```

### CI/CD Integration
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "CI System" \
  --auth-date "2024-01-15" \
  --rate-limit 20 \
  --threads 50 \
  --passive-only

# Export for CI/CD
jq '.findings[] | select(.severity=="Critical" or .severity=="High")' \
  reports/*/report.json > critical_findings.json
```

### Multi-Domain Testing
```bash
for domain in example.com test.com acme.org; do
  python3 bug_bounty_scanner.py $domain \
    --authorized-by "Team" \
    --auth-date "2024-01-15"
  sleep 300  # Wait 5 minutes between scans
done
```

---

## Troubleshooting Commands

### Check Installation
```bash
python3 verify_installation.py
```

### View Current Logs
```bash
tail -f scans/scan_*.log
```

### Check Recent Findings
```bash
jq '.findings | length' reports/*/report.json
```

### Get Summary Stats
```bash
jq '.metadata' reports/*/report.json
```

### Find Specific Vulnerability Type
```bash
# Find all SQLi findings
jq '.findings[] | select(.type | contains("SQL"))' reports/*/report.json

# Find all critical findings
jq '.findings[] | select(.severity=="Critical")' reports/*/report.json
```

### Extract Affected Assets
```bash
jq '[.findings[].affected_asset] | unique' reports/*/report.json
```

---

## Security Tips

### Before Every Scan
- ✅ Verify you have written authorization
- ✅ Check authorization is from domain owner
- ✅ Confirm authorization date is current
- ✅ Review target domain list
- ✅ Check scope limitations (exclusions)

### During Scan
- ✅ Monitor for errors in logs
- ✅ Don't run other tests on target
- ✅ Keep emergency contact accessible
- ✅ Monitor target system health

### After Scan
- ✅ Review critical findings immediately
- ✅ Notify security team
- ✅ Archive reports securely
- ✅ Plan remediation
- ✅ Schedule re-scan

---

## Performance Tuning

### Slow Target Site
```bash
--rate-limit 1      # 1 request/second
--threads 2         # 2 concurrent threads
--timeout 60        # 60 second timeout
```

### Fast Local Network
```bash
--rate-limit 50     # 50 requests/second
--threads 100       # 100 concurrent threads
--timeout 5         # 5 second timeout
```

### Limited Bandwidth
```bash
--rate-limit 2      # 2 requests/second
--threads 5         # 5 concurrent threads
--timeout 45        # 45 second timeout
```

---

## Stop Scan

### Graceful Shutdown
```bash
Press: Ctrl+C
```

The tool will:
- Stop accepting new requests
- Complete in-progress tests
- Save audit trail
- Generate available reports

---

## Get Help

```bash
# Show all options
python3 bug_bounty_scanner.py --help

# View documentation
cat README.md        # Full guide
cat QUICKSTART.md    # Quick reference
cat ADVANCED.md      # Advanced usage

# Check installation
python3 verify_installation.py

# Review logs
tail -f scans/scan_*.log
```

---

## Exit Codes

```
0  = Successful scan
1  = Scan error or failed authorization
Ctrl+C = User interrupted (emergency kill switch)
```

---

## File Reference

```
bug_bounty_scanner.py   # Main tool
requirements.txt        # Dependencies
README.md              # Complete guide
QUICKSTART.md          # Quick start
ADVANCED.md            # Advanced config
AUTHORIZATION_TEMPLATE.md  # Legal templates
verify_installation.py # Installation check
```

---

## Quick Reference (TL;DR)

```bash
# Install
pip install -r requirements.txt

# Run basic scan
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15"

# View results
firefox reports/*/report.html

# Read findings
jq '.findings' reports/*/report.json
```

---

This cheatsheet covers all common usage patterns. For detailed documentation, see README.md.
