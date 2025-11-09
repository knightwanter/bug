# Automated Bug Bounty Testing Tool

A comprehensive, safe, and auditable vulnerability assessment platform for authorized security testing on Kali Linux.

## Overview

This tool provides fully automated, non-destructive security testing with:

- **Comprehensive Vulnerability Coverage**: OWASP Top 10, extended vulnerability classes
- **Exhaustive Discovery**: Subdomains, endpoints, services, APIs, cloud infrastructure
- **Multiple Vulnerability Types**: SQLi, XSS, CSRF, SSRF, XXE, SSTI, RCE, LFI, and 30+ more
- **Cloud Security Checks**: S3 buckets, IAM misconfiguration, metadata service exposure
- **Secrets Detection**: API keys, credentials, tokens in public sources
- **Credential-based Scanning**: Support for authenticated testing
- **Immutable Audit Trail**: Full compliance logging for legal requirements
- **Rate Limiting & Safety**: Built-in protections against resource exhaustion
- **Comprehensive Reporting**: JSON, HTML, SARIF, CSV formats with CWE/CVSS mapping

## Installation

### Prerequisites

- Kali Linux (or compatible Linux distribution)
- Python 3.8+
- pip package manager
- Optional tools (for enhanced enumeration):
  - `amass` - Advanced subdomain enumeration
  - `assetfinder` - Asset discovery
  - `subfinder` - Subdomain finding
  - `dig` - DNS queries

### Setup Steps

```bash
# Clone or download the tool
cd bug-bounty-scanner

# Install Python dependencies
pip install -r requirements.txt

# Make script executable
chmod +x bug_bounty_scanner.py

# (Optional) Install external tools for enhanced scanning
sudo apt-get install dnsutils  # For dig command
# Install Amass, assetfinder, subfinder from their respective repos
```

### Install Optional Scanning Tools

```bash
# Install Amass (https://github.com/OWASP/Amass)
go install -v github.com/OWASP/Amass/v3/...@latest

# Install assetfinder (https://github.com/tomnomnom/assetfinder)
go install github.com/tomnomnom/assetfinder@latest

# Install subfinder (https://github.com/projectdiscovery/subfinder)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Add to PATH
export PATH=$PATH:$(go env GOPATH)/bin
```

## Usage

### Basic Scan

```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "John Doe <john@acme.com>" \
  --auth-date "2024-01-15"
```

### Advanced Scan with Options

```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --allow example.com staging.example.com \
  --deny internal.example.com \
  --username admin \
  --password SecurePassword123 \
  --rate-limit 10 \
  --threads 20 \
  --timeout 45 \
  --passive-only
```

### Command-Line Arguments

```
positional arguments:
  domain                Target domain to scan

optional arguments:
  --authorized-by       Name/email of person authorizing the test (REQUIRED)
  --auth-date          Authorization date in YYYY-MM-DD format (REQUIRED)
  --allow              Allowlist of domains to include in scan
  --deny               Denylist of domains to exclude from scan
  --username           Username for credentialed scanning
  --password           Password for credentialed scanning
  --rate-limit         Requests per second (default: 5)
  --threads            Maximum concurrent threads (default: 10)
  --timeout            Request timeout in seconds (default: 30)
  --passive-only       Only perform passive reconnaissance (no active testing)
  --output-dir         Report output directory (default: ./reports)
```

## Features in Detail

### Phase 1: Passive OSINT
- Internet Archive historical data analysis
- GitHub repository scanning for leaks
- Pastebin credential check
- DNS history analysis
- SSL certificate transparency logs

### Phase 2: Subdomain Enumeration
- Multiple enumeration tools (Amass, assetfinder, subfinder)
- DNS brute-force for common subdomains
- Subdomain takeover detection
- CNAME analysis for vulnerable services

### Phase 3: Service Discovery
- Port scanning (common and uncommon ports)
- Service identification
- Endpoint mapping
- Host-to-port correlation

### Phase 4: Web Vulnerability Scanning

#### SQL Injection (SQLi)
- Parameterized query bypass detection
- Database error message analysis
- UNION-based, time-based indicators

#### Cross-Site Scripting (XSS)
- Reflected XSS detection
- Payload validation in responses
- Parameter reflection analysis

#### Cross-Site Request Forgery (CSRF)
- CSRF token verification
- Form analysis
- SameSite cookie evaluation

#### Open Redirects
- Redirect parameter fuzzing
- External URL detection
- Phishing vector analysis

#### File Uploads
- Upload endpoint discovery
- File type validation testing
- Execution restriction checks

#### Local File Inclusion (LFI) / Remote File Inclusion (RFI)
- Path traversal sequence testing
- PHP wrapper detection
- Remote file inclusion payloads

#### XML External Entity (XXE)
- Entity processing detection
- External entity injection
- File disclosure indicators

#### Server-Side Template Injection (SSTI)
- Template expression evaluation
- Math payload testing
- Engine-specific payloads

#### CORS Configuration
- Wildcard origin detection
- Credential with wildcard analysis
- Broad origin allowance

#### Information Disclosure
- Sensitive file detection (.git, .env, config files)
- Directory listing
- Backup file exposure

#### Admin Interface Discovery
- Common admin paths
- Protected vs. public detection
- Default credentials risk assessment

### Phase 5: API Testing
- Authentication bypass detection
- IDOR (Insecure Direct Object Reference) testing
- Parameter fuzzing
- Response analysis

### Phase 6: Secrets Detection
- GitHub secret scanning
- Public S3 bucket identification
- API key pattern matching
- Hardcoded credential detection

### Phase 7: Cloud Configuration
- AWS metadata service accessibility
- GCP metadata service exposure
- Azure metadata detection
- IAM misconfiguration

### Phase 8: Dependency Scanning
- Outdated package detection
- Known CVE matching
- Component vulnerability assessment

## Reports

The tool generates multiple report formats:

### JSON Report (`report.json`)
Complete structured data with all findings, metadata, recommendations, and audit trail.

```json
{
  "metadata": {
    "scan_id": "...",
    "target_domain": "example.com",
    "scan_date": "2024-01-15T10:30:45.123456",
    "total_findings": 15,
    "critical_count": 2,
    "high_count": 5,
    ...
  },
  "findings": [...],
  "audit_trail": [...]
}
```

### HTML Report (`report.html`)
Human-readable report with severity-based color coding and summary statistics.

### SARIF Report (`report.sarif`)
Standard format for tool integration with CI/CD pipelines and SIEM systems.

### CSV Report (`report.csv`)
Spreadsheet-compatible format for further analysis and tracking.

## Security & Compliance

### Authorization Requirements

This tool **requires explicit authorization** before execution:

1. **Authorization Verification**
   - User must provide authorizer name/email
   - Authorization date must be documented
   - Confirmation prompt before scan begins

2. **Legal Compliance**
   - Tool enforces authorization check
   - Audit trail documents all activities
   - Non-destructive testing only

### Audit Trail

All activities logged to immutable audit logs:
- Location: `audit_logs/audit_[SCAN_ID].jsonl`
- Entries include timestamp, event, hash for verification
- Thread-safe appending prevents tampering

### Rate Limiting

- Configurable requests per second (default: 5)
- Token bucket rate limiter
- Thread concurrency controls
- Prevents target resource exhaustion

### Safety Features

- **Kill Switch**: Ctrl+C triggers emergency shutdown
- **Timeout Protection**: Configurable request timeouts
- **Thread Limits**: Maximum concurrent thread control
- **Allowlist/Denylist**: Scope control for multi-domain targets

## Configuration

### Custom Rate Limiting

```bash
# Aggressive scanning (20 req/sec)
--rate-limit 20

# Conservative scanning (2 req/sec)
--rate-limit 2
```

### Credentialed Scanning

For testing authenticated endpoints:

```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --username admin@example.com \
  --password "SecurePassword123"
```

### Scope Control

Limit scanning to specific subdomains:

```bash
# Only scan specific subdomains
--allow api.example.com staging.example.com

# Exclude sensitive domains
--deny internal.example.com admin.example.com database.example.com
```

## Output Directory Structure

```
reports/
├── [SCAN_ID]/
│   ├── report.json      # Complete findings
│   ├── report.html      # Visual report
│   ├── report.sarif     # CI/CD integration format
│   └── report.csv       # Spreadsheet format
scans/
├── scan_[SCAN_ID].log   # Detailed scan log
audit_logs/
├── audit_[SCAN_ID].jsonl # Immutable audit trail
```

## Examples

### Example 1: Basic Authorized Scan

```bash
python3 bug_bounty_scanner.py acme.com \
  --authorized-by "Jane Smith" \
  --auth-date "2024-01-15"
```

### Example 2: Multi-Subdomain with Exclusions

```bash
python3 bug_bounty_scanner.py acme.com \
  --authorized-by "Security Team <security@acme.com>" \
  --auth-date "2024-01-15" \
  --allow acme.com api.acme.com staging.acme.com \
  --deny "db.acme.com" "internal.acme.com"
```

### Example 3: Credentialed Authenticated Scan

```bash
python3 bug_bounty_scanner.py acme.com \
  --authorized-by "John Doe" \
  --auth-date "2024-01-15" \
  --username testuser@acme.com \
  --password "TemporaryPassword123" \
  --rate-limit 10
```

### Example 4: Passive Reconnaissance Only

```bash
python3 bug_bounty_scanner.py acme.com \
  --authorized-by "Compliance Team" \
  --auth-date "2024-01-15" \
  --passive-only
```

## Vulnerability Categories Tested

### OWASP Top 10 & Extended

1. **SQL Injection (SQLi)** - Database manipulation via input
2. **Cross-Site Scripting (XSS)** - JS injection in rendered pages
3. **Cross-Site Request Forgery (CSRF)** - Unauthorized state changes
4. **Broken Authentication** - Weak auth mechanisms
5. **Broken Access Control** - Unauthorized resource access
6. **Insecure Deserialization** - Unsafe object deserialization
7. **Remote Code Execution (RCE)** - Arbitrary code execution
8. **Local File Inclusion (LFI)** - Local file disclosure
9. **Directory Traversal** - Out-of-bounds path access
10. **Command Injection** - Shell command execution

### Extended Vulnerabilities

11. **XML External Entity (XXE)** - XML parser exploitation
12. **Server-Side Request Forgery (SSRF)** - Internal network access
13. **Open Redirects** - Unvalidated redirects
14. **Weak CORS** - Improper cross-origin configuration
15. **Information Disclosure** - Sensitive data leakage
16. **Admin Interface Exposure** - Unprotected admin panels
17. **Subdomain Takeover** - Dangling DNS records
18. **Data Leak / PII Exposure** - Personal data disclosure
19. **Exposed Secrets** - API keys and credentials
20. **Cloud Misconfiguration** - S3 buckets, IAM issues
21. **Template Injection (SSTI)** - Template engine exploitation
22. **Business Logic Flaws** - Workflow bypass vulnerabilities
23. **Rate Limiting Bypass** - Brute force enablement
24. **Cache Poisoning** - Shared cache exploitation
25. **WebSocket Attacks** - Insecure WebSocket auth

## Limitations

### Deliberately Excluded

The tool **intentionally skips**:
- HTTP/TLS security headers (X-Frame-Options, CSP, etc.)
- Best practices evaluation
- Performance testing
- Destructive operations

### Not Included

- Password reset flow exploitation
- Complex business logic flaws (require manual analysis)
- Social engineering attacks
- Hardware/infrastructure testing

## Troubleshooting

### "Command not found" errors

Install missing tools:
```bash
sudo apt-get install dnsutils
# Or install Amass, assetfinder, subfinder
```

### SSL certificate verification errors

The tool uses `verify=False` for SSL connections. For production, implement custom CA validation:

```python
# In bug_bounty_scanner.py, modify requests calls to:
verify='/path/to/ca-bundle.crt'
```

### Rate limiting too aggressive/conservative

Adjust for your target:
```bash
--rate-limit 2    # Conservative
--rate-limit 10   # Moderate
--rate-limit 50   # Aggressive
```

### Timeout errors on slow networks

Increase timeout:
```bash
--timeout 60  # 60 seconds
```

## Legal & Ethical Disclaimer

**CRITICAL**: This tool is **exclusively** for authorized security testing. Unauthorized access to computer systems is illegal.

- Only test domains you own or have explicit written authorization to test
- Tool enforces authorization checks
- Obtain proper legal authorization before use
- Maintain immutable audit trail for compliance
- Do not use for malicious purposes

## Contributing

Contributions are welcome:

1. Add new vulnerability checks
2. Improve detection accuracy
3. Enhance reporting capabilities
4. Add support for additional cloud providers
5. Optimize performance

## License

GPL-3.0 License

## Support

For issues, questions, or suggestions:
1. Check troubleshooting section
2. Review audit logs for detailed information
3. Check tool output and report generation

## Changelog

### Version 1.0.0
- Initial release
- 25+ vulnerability types covered
- Multi-format reporting
- Full audit trail
- Rate limiting and safety features
