# Quick Start Guide

## 1-Minute Setup

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Verify Authorization
You must have:
- ✅ Written authorization from domain owner
- ✅ Authorizer name/email
- ✅ Authorization date

### Step 3: Run Basic Scan
```bash
python3 bug_bounty_scanner.py yourdomain.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15"
```

### Step 4: Check Reports
```bash
# View findings
cat reports/[SCAN_ID]/report.json

# Open HTML report
firefox reports/[SCAN_ID]/report.html
```

---

## Common Scenarios

### Scenario 1: Quick Subdomain Enumeration
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --passive-only
```
**What it does**: Finds subdomains without active testing

---

### Scenario 2: Deep Scan with Multiple Subdomains
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "John Doe" \
  --auth-date "2024-01-15" \
  --allow api.example.com app.example.com \
  --deny internal.example.com
```
**What it does**: Tests multiple subdomains while excluding sensitive ones

---

### Scenario 3: Authenticated Testing
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "QA Team" \
  --auth-date "2024-01-15" \
  --username testuser \
  --password "TestPassword123"
```
**What it does**: Tests authenticated endpoints and functionality

---

### Scenario 4: High-Performance Aggressive Scan
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Penetration Tester" \
  --auth-date "2024-01-15" \
  --rate-limit 20 \
  --threads 20 \
  --timeout 45
```
**What it does**: Fast, intensive scanning (use carefully on target)

---

### Scenario 5: Conservative Slow Scan
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Auditor" \
  --auth-date "2024-01-15" \
  --rate-limit 2 \
  --threads 5
```
**What it does**: Gentle scanning that won't overload target

---

## Understanding Output

### During Scan
```
2024-01-15 10:30:45 - root - INFO - Starting bug bounty scan for example.com
2024-01-15 10:30:45 - root - INFO - Phase 1: Passive reconnaissance...
2024-01-15 10:30:50 - root - INFO - Phase 2: Subdomain enumeration...
2024-01-15 10:31:00 - root - INFO - Phase 3: Service discovery...
...
```

### After Scan
```
Scan completed!
Total findings: 12

Reports:
  - JSON: reports/[SCAN_ID]/report.json
  - HTML: reports/[SCAN_ID]/report.html
  - SARIF: reports/[SCAN_ID]/report.sarif
  - CSV: reports/[SCAN_ID]/report.csv

Audit trail: audit_logs/audit_[SCAN_ID].jsonl
```

---

## Report Format Quick Reference

### Critical Findings (Fix ASAP)
- SQL Injection
- Remote Code Execution
- Broken Authentication
- Exposed Admin Panels

### High Priority (Fix Soon)
- XSS vulnerabilities
- CSRF issues
- LFI/RFI exposure
- Open Redirects

### Medium Priority (Schedule Fix)
- Information Disclosure
- Weak CORS
- Admin Discovery
- API Issues

### Low Priority (Document)
- Directory Listing
- Verbose Errors
- Informational Only

---

## Interpreting Severity Levels

| Severity | CVSS | Impact | Timeline |
|----------|------|--------|----------|
| Critical | 9.0-10 | System compromise possible | Fix immediately |
| High | 7.0-8.9 | Significant data risk | Fix within days |
| Medium | 4.0-6.9 | Limited impact | Fix within weeks |
| Low | 0.1-3.9 | Minor risk | Document |

---

## Finding Example

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "type": "SQL Injection (SQLi)",
  "severity": "Critical",
  "confidence": "High",
  "title": "Potential SQL Injection",
  "description": "Parameter 'id' on http://api.example.com:443 may be vulnerable to SQL injection",
  "affected_asset": "http://api.example.com:443?id=[input]",
  "impact": "Database compromise, data theft, authentication bypass",
  "remediation": "Use parameterized queries/ORM, input validation",
  "cwe_id": "CWE-89",
  "cvss_score": 9.8,
  "evidence": ["Payload: ' OR '1'='1", "Response code: 200"],
  "poc": "curl 'http://api.example.com?id=1%27 OR %271%27=%271'",
  "tags": ["sqli", "database", "critical"]
}
```

---

## Safety Features

### Kill Switch (Stop Scan Anytime)
```
Press: Ctrl+C
```

### Rate Limiting (Protect Target)
```bash
--rate-limit 5     # Default: 5 requests/second
--rate-limit 2     # Gentle: 2 requests/second
--rate-limit 10    # Aggressive: 10 requests/second
```

### Thread Control (Manage Resources)
```bash
--threads 5        # Conservative
--threads 20       # Default
--threads 50       # Aggressive
```

### Timeout Control
```bash
--timeout 30       # Default: 30 seconds
--timeout 60       # For slow networks
--timeout 10       # For fast networks
```

---

## Troubleshooting

### "Port open" but scan shows nothing
- Tool only actively tests common web ports (80, 443)
- Other services require manual investigation

### Slow scan
- Reduce rate-limit: `--rate-limit 10` → `--rate-limit 2`
- Check network connectivity
- Some tools (amass, subfinder) may be slow

### Missing subdomain enumeration
- Install optional tools:
  ```bash
  # Ubuntu/Debian
  sudo apt-get install dnsutils

  # Or install Go-based tools:
  go install github.com/OWASP/Amass/v3/...@latest
  ```

### SSL certificate errors
Tool skips verification by default. To require verification:
- Configure proper CA bundle
- Modify tool's requests calls

---

## File Locations After Scan

```
reports/[SCAN_ID]/
├── report.json     ← Full findings (parse this)
├── report.html     ← View in browser
├── report.sarif    ← For CI/CD tools
└── report.csv      ← Open in Excel

scans/
└── scan_[SCAN_ID].log  ← Detailed logs

audit_logs/
└── audit_[SCAN_ID].jsonl  ← Compliance record
```

---

## Next Steps After Scan

1. **Review Critical/High findings**
   - Read remediation guidance
   - Assign to development team

2. **Schedule Medium/Low fixes**
   - Add to backlog
   - Document business context

3. **Generate reports for stakeholders**
   - Share HTML report
   - Export CSV for tracking

4. **Schedule re-scan**
   - Verify fixes
   - Check for new issues

---

## Advanced Usage

### Custom Output Directory
```bash
--output-dir /path/to/reports
```

### Domain-specific scanning
```bash
--allow api.example.com staging.example.com
```

### Exclude certain domains
```bash
--deny internal.example.com admin.example.com
```

### Passive reconnaissance only
```bash
--passive-only
```

---

## Getting Help

1. Check README.md for detailed documentation
2. Review tool's diagnostic logs: `scans/scan_[SCAN_ID].log`
3. Check audit trail: `audit_logs/audit_[SCAN_ID].jsonl`
4. For tool issues, examine the Python error messages

---

**Remember**: Always get written authorization before testing!
