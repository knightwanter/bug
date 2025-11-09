# Advanced Configuration & Usage Guide

## Environment Variables

### Custom Configuration via Environment

```bash
# Set custom rate limiting
export BBS_RATE_LIMIT=10
export BBS_MAX_THREADS=20
export BBS_TIMEOUT=45

# Set custom output paths
export BBS_REPORT_DIR=/custom/path/reports
export BBS_AUDIT_DIR=/custom/path/audit_logs
export BBS_SCAN_LOG_DIR=/custom/path/scans

# Enable debug logging
export BBS_DEBUG=1

# Run with environment variables
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Your Name" \
  --auth-date "2024-01-15"
```

---

## Scripted Automation

### Batch Testing Multiple Domains

Create `batch_scan.sh`:

```bash
#!/bin/bash

DOMAINS=("example.com" "test.com" "acme.org")
AUTHORIZER="Security Team"
AUTH_DATE="2024-01-15"

for domain in "${DOMAINS[@]}"; do
    echo "Scanning $domain..."
    python3 bug_bounty_scanner.py "$domain" \
        --authorized-by "$AUTHORIZER" \
        --auth-date "$AUTH_DATE" \
        --rate-limit 5

    # Wait between scans
    sleep 300
done

echo "All scans completed!"
```

Run with:
```bash
chmod +x batch_scan.sh
./batch_scan.sh
```

### Scheduled Scanning (Cron)

Add to crontab:

```bash
# Weekly scan every Sunday at 2 AM
0 2 * * 0 cd /path/to/tool && python3 bug_bounty_scanner.py example.com \
    --authorized-by "Security Team" \
    --auth-date "2024-01-15" >> /var/log/bbs_cron.log 2>&1

# Monthly comprehensive scan first day of month
0 3 1 * * cd /path/to/tool && python3 bug_bounty_scanner.py example.com \
    --authorized-by "Security Team" \
    --auth-date "2024-01-15" \
    --rate-limit 10 --threads 20 >> /var/log/bbs_cron.log 2>&1
```

---

## Integration with Other Tools

### JSON Report Processing

Extract specific findings with `jq`:

```bash
# Get all critical findings
jq '.findings[] | select(.severity=="Critical")' report.json

# Get all SQLi findings
jq '.findings[] | select(.type | contains("SQL"))' report.json

# Count findings by severity
jq '.findings | group_by(.severity) | map({severity: .[0].severity, count: length})' report.json

# Export just titles and assets
jq '.findings[] | {title: .title, asset: .affected_asset}' report.json > findings.json
```

### CSV Processing

Process results with Excel/Google Sheets:

```bash
# Convert CSV to better format
python3 << 'EOF'
import csv
import json

with open('report.csv', 'r') as f:
    reader = csv.DictReader(f)
    findings = list(reader)

# Group by severity
critical = [f for f in findings if f['Severity'] == 'Critical']
high = [f for f in findings if f['Severity'] == 'High']

print(f"Critical: {len(critical)}")
print(f"High: {len(high)}")

# Save to JSON
with open('grouped_findings.json', 'w') as f:
    json.dump({'critical': critical, 'high': high}, f, indent=2)
EOF
```

### Integration with Slack Notifications

Create `notify_slack.py`:

```python
#!/usr/bin/env python3
import json
import requests
import sys
from pathlib import Path

def send_slack_notification(report_file, webhook_url):
    """Send scan results to Slack"""
    with open(report_file, 'r') as f:
        report = json.load(f)

    metadata = report['metadata']

    message = {
        "text": f"Security Scan Completed: {metadata['target_domain']}",
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"Scan Results: {metadata['target_domain']}"
                }
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Critical:* {metadata['critical_count']}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*High:* {metadata['high_count']}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Medium:* {metadata['medium_count']}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Low:* {metadata['low_count']}"
                    }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Total Findings:* {metadata['total_findings']}"
                }
            }
        ]
    }

    response = requests.post(webhook_url, json=message)
    return response.status_code == 200

if __name__ == "__main__":
    report_file = sys.argv[1]
    webhook_url = sys.argv[2]

    if send_slack_notification(report_file, webhook_url):
        print("Slack notification sent!")
    else:
        print("Failed to send notification")
```

Use:
```bash
python3 notify_slack.py reports/[SCAN_ID]/report.json https://hooks.slack.com/services/YOUR/WEBHOOK/URL
```

---

## Custom Payloads & Testing

### Extending SQL Injection Tests

Modify `_test_sqli()` method to add custom payloads:

```python
def _test_sqli(self, base_url: str):
    """Test for SQL Injection vulnerabilities"""

    # Add custom payloads for your target
    payloads = [
        "' OR '1'='1",
        "' OR 1=1 --",
        "' UNION SELECT NULL --",
        "1' OR 'a'='a",
        # Custom payloads for your application
        "admin' --",
        "' AND 1=1 --",
        "' OR 'x'='x",
    ]
    # ... rest of method
```

### Custom API Testing

Add organization-specific API endpoints:

```python
def _api_testing(self):
    """Test APIs for vulnerabilities"""

    api_endpoints = [
        "/api/",
        "/api/v1/",
        "/api/v2/",
        "/rest/",
        "/graphql",
        # Custom endpoints for your API
        "/api/internal/",
        "/api/admin/",
        "/api/beta/",
    ]
    # ... rest of method
```

---

## Performance Tuning

### Optimal Settings for Different Scenarios

#### Conservative Scan (Stealth)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --rate-limit 1 \
  --threads 2 \
  --timeout 60
```
- 1 request/second
- 2 concurrent threads
- Low server load

#### Balanced Scan (Production)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --rate-limit 5 \
  --threads 10 \
  --timeout 30
```
- 5 requests/second
- 10 concurrent threads
- Moderate speed

#### Aggressive Scan (Testing/Development)
```bash
python3 bug_bounty_scanner.py example.com \
  --authorized-by "Security Team" \
  --auth-date "2024-01-15" \
  --rate-limit 20 \
  --threads 50 \
  --timeout 15
```
- 20 requests/second
- 50 concurrent threads
- Fast completion

### Memory & CPU Optimization

```python
# Monitor resource usage during scan
import psutil
import os

process = psutil.Process(os.getpid())

# Get memory info
mem = process.memory_info()
print(f"Memory: {mem.rss / 1024 / 1024:.2f} MB")

# Get CPU usage
cpu = process.cpu_percent(interval=1)
print(f"CPU: {cpu}%")
```

---

## Compliance & Audit

### Generate Compliance Report

```python
import json
from pathlib import Path

def generate_compliance_report(audit_log_file):
    """Generate compliance summary from audit trail"""
    with open(audit_log_file, 'r') as f:
        events = [json.loads(line) for line in f]

    compliance_report = {
        "total_events": len(events),
        "scan_start": events[0]["timestamp"],
        "scan_end": events[-1]["timestamp"],
        "authorization_verified": any(
            "Authorization verified" in e["event"] for e in events
        ),
        "events_by_level": {}
    }

    # Count events by level
    for event in events:
        level = event["level"]
        compliance_report["events_by_level"][level] = \
            compliance_report["events_by_level"].get(level, 0) + 1

    return compliance_report
```

### Export Audit Trail for Legal Review

```bash
# Pretty-print audit trail
python3 << 'EOF'
import json

with open('audit_logs/audit_[SCAN_ID].jsonl', 'r') as f:
    entries = [json.loads(line) for line in f]

# Export as JSON
with open('audit_review.json', 'w') as f:
    json.dump(entries, f, indent=2)

# Print summary
print(f"Total audit entries: {len(entries)}")
print(f"Authorization check: {entries[1]['event']}")
print(f"Scan start: {entries[0]['timestamp']}")
print(f"Scan end: {entries[-1]['timestamp']}")
EOF
```

---

## Troubleshooting Advanced Issues

### Debugging Network Issues

```bash
# Enable verbose logging
python3 -u bug_bounty_scanner.py example.com \
  --authorized-by "Team" \
  --auth-date "2024-01-15" 2>&1 | tee debug.log

# Check specific domain resolution
dig example.com
nslookup example.com
host example.com

# Test connectivity
curl -v https://example.com
ping example.com
```

### Memory Leaks Detection

```bash
import tracemalloc

tracemalloc.start()

# Run scanner code here

current, peak = tracemalloc.get_traced_memory()
print(f"Current: {current / 1024 / 1024:.2f} MB")
print(f"Peak: {peak / 1024 / 1024:.2f} MB")
tracemalloc.stop()
```

### Thread Deadlock Issues

Add watchdog timer:

```python
import threading
import time

def watchdog_timer(scanner):
    """Detect and handle scanner hangs"""
    start = time.time()
    while not scanner.killed:
        if time.time() - start > 3600:  # 1 hour timeout
            print("Scan timeout - emergency shutdown")
            scanner.killed = True
        time.sleep(30)

watchdog = threading.Thread(target=watchdog_timer, args=(scanner,), daemon=True)
watchdog.start()
```

---

## Custom Vulnerability Checks

### Adding New Vulnerability Test

```python
class BugBountyScanner:
    def _test_custom_vuln(self, base_url: str):
        """Test for custom organization-specific vulnerability"""
        self.logger.debug(f"Testing custom vuln on {base_url}...")

        try:
            response = requests.get(
                base_url,
                timeout=self.config.timeout_seconds,
                allow_redirects=False,
                verify=False
            )

            # Custom detection logic
            if "vulnerable_indicator" in response.text:
                finding = Finding(
                    id=str(uuid.uuid4()),
                    type=VulnerabilityType.BUSINESS_LOGIC,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    title="Custom Vulnerability Found",
                    description="Custom vulnerability description",
                    affected_asset=base_url,
                    impact="Potential system impact",
                    remediation="Fix recommendation",
                    cwe_id="CWE-XXX",
                    evidence=[response.text[:100]],
                    tags=["custom", "business-logic"]
                )
                self.findings.append(finding)
                self.logger.warning(f"Custom vuln found: {base_url}")
        except Exception as e:
            self.logger.debug(f"Custom test error: {e}")

    def _web_vulnerability_scanning(self):
        """Include custom test in scanning"""
        # ... existing tests ...
        self._test_custom_vuln(base_url)  # Add here
```

---

## Report Customization

### Generate Executive Summary

```python
def generate_executive_summary(report_file):
    """Generate executive summary from report"""
    with open(report_file, 'r') as f:
        report = json.load(f)

    metadata = report['metadata']

    summary = f"""
EXECUTIVE SUMMARY
=================

Target: {metadata['target_domain']}
Scan Date: {metadata['scan_date']}

FINDINGS SUMMARY
Critical: {metadata['critical_count']}
High: {metadata['high_count']}
Medium: {metadata['medium_count']}
Low: {metadata['low_count']}
Total: {metadata['total_findings']}

RISK ASSESSMENT
Risk Level: {"CRITICAL" if metadata['critical_count'] > 0 else "HIGH" if metadata['high_count'] > 3 else "MEDIUM"}

IMMEDIATE ACTION REQUIRED
- Address all Critical findings immediately
- Schedule High findings for this sprint
- Medium findings within 30 days

NEXT STEPS
1. Review findings with development team
2. Prioritize remediation
3. Schedule follow-up scan after fixes
"""

    return summary
```

---

## Integration with Security Platforms

### SIEM Integration (Splunk)

Export findings to Splunk HEC (HTTP Event Collector):

```python
import requests
import json

def send_to_splunk(report_file, splunk_hec_url, hec_token):
    """Send findings to Splunk"""
    with open(report_file, 'r') as f:
        report = json.load(f)

    for finding in report['findings']:
        event = {
            "event": finding,
            "sourcetype": "_json",
            "source": "bug_bounty_scanner"
        }

        headers = {"Authorization": f"Splunk {hec_token}"}
        requests.post(splunk_hec_url, json=event, headers=headers, verify=False)
```

### Ticketing System Integration (Jira)

```python
from jira import JIRA

def create_jira_tickets(report_file, jira_url, username, api_token):
    """Create Jira tickets for findings"""
    jira = JIRA(jira_url, basic_auth=(username, api_token))

    with open(report_file, 'r') as f:
        report = json.load(f)

    for finding in report['findings']:
        # Only create tickets for High/Critical
        if finding['severity'] in ['Critical', 'High']:
            issue_dict = {
                'project': {'key': 'SEC'},
                'issuetype': {'name': 'Bug'},
                'summary': finding['title'],
                'description': finding['description'],
                'priority': {'name': finding['severity']},
                'labels': finding['tags']
            }

            issue = jira.create_issue(fields=issue_dict)
            print(f"Created Jira ticket: {issue.key}")
```

---

## Performance Monitoring

### Generate Performance Report

```python
import time
import json

class PerformanceMonitor:
    def __init__(self):
        self.metrics = {
            "total_requests": 0,
            "successful_requests": 0,
            "failed_requests": 0,
            "total_time": 0,
            "start_time": time.time()
        }

    def get_report(self):
        elapsed = time.time() - self.metrics["start_time"]
        self.metrics["total_time"] = elapsed

        return {
            "elapsed_seconds": elapsed,
            "requests_per_second": self.metrics["total_requests"] / elapsed,
            "success_rate": self.metrics["successful_requests"] / self.metrics["total_requests"] * 100,
            **self.metrics
        }
```

---

This advanced guide covers integration, automation, customization, and monitoring of the bug bounty scanner tool for enterprise deployments.
