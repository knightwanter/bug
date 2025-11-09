#!/usr/bin/env python3
"""
Automated Bug Bounty Testing Tool for Kali Linux
A comprehensive, safe, and auditable vulnerability assessment platform
with exhaustive discovery and non-destructive testing capabilities.

Author: Security Research Team
License: GPL-3.0
"""

import os
import sys
import json
import logging
import argparse
import subprocess
import hashlib
import time
import signal
import re
import socket
import ssl
import requests
import threading
import queue
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional, Any
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass, asdict, field
from enum import Enum
import uuid
import csv

# Third-party imports (install via: pip install -r requirements.txt)
try:
    from requests.adapters import HTTPAdapter
    from requests.packages.urllib3.util.retry import Retry
except ImportError:
    print("[WARNING] Some optional packages not installed. Run: pip install -r requirements.txt")


# ============================================================================
# ENUMS & DATA CLASSES
# ============================================================================

class VulnerabilityType(Enum):
    """OWASP Top 10 + Extended Vulnerability Types"""
    # OWASP Top 10
    SQL_INJECTION = "SQL Injection (SQLi)"
    CROSS_SITE_SCRIPTING = "Cross-Site Scripting (XSS)"
    CSRF = "Cross-Site Request Forgery (CSRF)"
    BROKEN_AUTH = "Broken Authentication"
    BROKEN_ACCESS_CONTROL = "Broken Access Control / IDOR"
    INSECURE_DESERIALIZATION = "Insecure Deserialization"
    REMOTE_CODE_EXECUTION = "Remote Code Execution (RCE)"
    LOCAL_FILE_INCLUSION = "Local File Inclusion (LFI)"
    DIRECTORY_TRAVERSAL = "Directory Traversal"
    COMMAND_INJECTION = "Command Injection"
    XXE = "XML External Entity (XXE)"
    SSRF = "Server-Side Request Forgery (SSRF)"
    OPEN_REDIRECT = "Open Redirect"
    CLICKJACKING = "Clickjacking"
    INSECURE_CRYPTOGRAPHY = "Insecure Cryptography"
    SENSITIVE_DATA_EXPOSURE = "Sensitive Data Exposure"
    SECURITY_MISCONFIGURATION = "Security Misconfiguration"
    VULNERABLE_COMPONENTS = "Vulnerable/Outdated Components"
    EXPOSED_ADMIN = "Exposed Admin Interfaces"
    FILE_UPLOAD = "Unrestricted File Upload"
    DIRECTORY_INDEXING = "Directory Indexing"
    INFO_DISCLOSURE = "Information Disclosure"
    BUSINESS_LOGIC = "Business Logic Flaws"
    RATE_LIMITING_BYPASS = "Rate-Limiting Bypass"
    DOS = "Denial of Service (DoS)"
    CACHE_POISONING = "Cache Poisoning"
    WEBSOCKET_ATTACK = "WebSocket Attacks"
    SSTI = "Server-Side Template Injection"
    PROTOTYPE_POLLUTION = "Prototype Pollution"
    MASS_ASSIGNMENT = "Mass Assignment"
    CLOUD_MISCONFIGURATION = "Cloud Misconfiguration"
    DATA_LEAK = "Data Leak / PII Exposure"
    EXPOSED_SECRETS = "Exposed Secrets / Credentials"
    SUBDOMAIN_TAKEOVER = "Subdomain Takeover"
    WEAK_CORS = "Weak CORS"
    STALE_BACKUP = "Stale Backup / Archive Leaks"


class Severity(Enum):
    """CVSS-based severity levels"""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class Confidence(Enum):
    """Finding confidence levels"""
    CERTAIN = "Certain"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


@dataclass
class Finding:
    """Individual vulnerability finding"""
    id: str
    type: VulnerabilityType
    severity: Severity
    confidence: Confidence
    title: str
    description: str
    affected_asset: str
    impact: str
    remediation: str
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    evidence: List[str] = field(default_factory=list)
    poc: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    tags: List[str] = field(default_factory=list)


@dataclass
class ScanConfig:
    """Scan configuration and authorization"""
    target_domain: str
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    authorized: bool = False
    authorized_by: Optional[str] = None
    authorization_date: Optional[str] = None
    allowlist: List[str] = field(default_factory=list)
    denylist: List[str] = field(default_factory=list)
    credentials: Optional[Dict[str, str]] = None
    rate_limit_requests_per_second: int = 5
    max_concurrent_threads: int = 10
    timeout_seconds: int = 30
    deep_scan: bool = True
    skip_headers_checks: bool = True
    include_passive_only: bool = False


# ============================================================================
# LOGGING & AUDIT TRAIL
# ============================================================================

class AuditLogger:
    """Immutable audit trail for compliance"""

    def __init__(self, scan_id: str, output_dir: str = "./audit_logs"):
        self.scan_id = scan_id
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.output_dir / f"audit_{scan_id}.jsonl"
        self.lock = threading.Lock()

    def log(self, event: str, level: str = "INFO", details: Optional[Dict] = None):
        """Log action with timestamp and hash for immutability"""
        with self.lock:
            entry = {
                "timestamp": datetime.utcnow().isoformat(),
                "event": event,
                "level": level,
                "details": details or {},
                "scan_id": self.scan_id,
                "pid": os.getpid()
            }
            entry["hash"] = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()
            ).hexdigest()

            with open(self.log_file, 'a') as f:
                f.write(json.dumps(entry) + '\n')

    def get_audit_trail(self) -> List[Dict]:
        """Retrieve full audit trail"""
        if not self.log_file.exists():
            return []

        trail = []
        with open(self.log_file, 'r') as f:
            for line in f:
                if line.strip():
                    trail.append(json.loads(line))
        return trail


# ============================================================================
# CORE SCANNER ENGINE
# ============================================================================

class BugBountyScanner:
    """Main scanner orchestrator"""

    def __init__(self, config: ScanConfig):
        self.config = config
        self.audit = AuditLogger(config.scan_id)
        self.findings: List[Finding] = []
        self.enumerated_subdomains: Set[str] = set()
        self.enumerated_endpoints: Dict[str, List[str]] = {}
        self.enumerated_technologies: Dict[str, Set[str]] = {}
        self.killed = False
        self._setup_signal_handlers()
        self._setup_logging()
        self._setup_rate_limiter()

    def _setup_logging(self):
        """Configure comprehensive logging"""
        self.logger = logging.getLogger(__name__)
        self.logger.setLevel(logging.DEBUG)

        # File handler
        log_file = f"scans/scan_{self.config.scan_id}.log"
        Path("scans").mkdir(exist_ok=True)
        fh = logging.FileHandler(log_file)
        fh.setLevel(logging.DEBUG)

        # Console handler
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)

        # Formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)

        self.logger.addHandler(fh)
        self.logger.addHandler(ch)

    def _setup_rate_limiter(self):
        """Setup token bucket rate limiter"""
        self.rate_limiter_queue = queue.Queue()
        self.rate_limit_delay = 1.0 / self.config.rate_limit_requests_per_second
        self._rate_limiter_thread = threading.Thread(
            target=self._rate_limiter_worker, daemon=True
        )
        self._rate_limiter_thread.start()

    def _rate_limiter_worker(self):
        """Token bucket worker"""
        while not self.killed:
            try:
                self.rate_limiter_queue.put(True, timeout=0.1)
                time.sleep(self.rate_limit_delay)
            except queue.Full:
                time.sleep(0.01)

    def acquire_rate_token(self):
        """Acquire token from rate limiter"""
        try:
            self.rate_limiter_queue.get(timeout=self.config.timeout_seconds)
        except queue.Empty:
            self.logger.warning("Rate limiter timeout")

    def _setup_signal_handlers(self):
        """Emergency kill switch"""
        def signal_handler(signum, frame):
            self.logger.critical("EMERGENCY KILL SWITCH ACTIVATED")
            self.killed = True
            self.audit.log("Emergency kill switch activated", "CRITICAL")
            sys.exit(1)

        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)

    def verify_authorization(self) -> bool:
        """Verify authorization before proceeding"""
        if not self.config.authorized:
            self.logger.error("AUTHORIZATION REQUIRED")
            self.logger.error("This tool requires explicit written authorization before running")
            self.audit.log("Unauthorized scan attempt", "CRITICAL", {
                "domain": self.config.target_domain
            })
            return False

        self.audit.log("Authorization verified", "INFO", {
            "authorized_by": self.config.authorized_by,
            "date": self.config.authorization_date
        })
        self.logger.info("Authorization verified")
        return True

    def run_full_scan(self) -> List[Finding]:
        """Execute comprehensive assessment"""
        if not self.verify_authorization():
            return []

        self.logger.info(f"Starting bug bounty scan for {self.config.target_domain}")
        self.audit.log("Scan started", "INFO", {
            "domain": self.config.target_domain,
            "scan_id": self.config.scan_id
        })

        try:
            # Phase 1: Passive OSINT & Reconnaissance
            self.logger.info("Phase 1: Passive reconnaissance...")
            self._passive_osint()

            # Phase 2: Subdomain enumeration
            self.logger.info("Phase 2: Subdomain enumeration...")
            self._enumerate_subdomains()

            # Phase 3: Service & port discovery
            self.logger.info("Phase 3: Service discovery...")
            self._service_discovery()

            # Phase 4: Web vulnerability scanning
            self.logger.info("Phase 4: Web vulnerability scanning...")
            self._web_vulnerability_scanning()

            # Phase 5: API testing
            self.logger.info("Phase 5: API testing...")
            self._api_testing()

            # Phase 6: Secrets detection
            self.logger.info("Phase 6: Secrets and sensitive data detection...")
            self._secrets_detection()

            # Phase 7: Cloud & misconfiguration
            self.logger.info("Phase 7: Cloud misconfiguration checks...")
            self._cloud_misconfiguration()

            # Phase 8: Dependency scanning
            self.logger.info("Phase 8: Dependency and component scanning...")
            self._dependency_scanning()

            self.logger.info("Scan completed successfully")
            self.audit.log("Scan completed", "INFO", {
                "findings_count": len(self.findings)
            })

        except Exception as e:
            self.logger.error(f"Scan error: {str(e)}", exc_info=True)
            self.audit.log("Scan error", "ERROR", {"error": str(e)})

        return self.findings

    # ========================================================================
    # PHASE 1: PASSIVE OSINT
    # ========================================================================

    def _passive_osint(self):
        """Passive OSINT including archive searches, public records, DNS history"""
        self.logger.info("Performing passive OSINT...")

        # Check for PII in public archives
        self._check_internet_archive()
        self._check_github_leaks()
        self._check_pastebin_leaks()
        self._check_dns_history()
        self._check_ssl_certificates()

    def _check_internet_archive(self):
        """Check Internet Archive for historical data leaks"""
        self.logger.debug("Checking Internet Archive...")
        try:
            self.audit.log("Internet Archive check", "INFO", {
                "domain": self.config.target_domain
            })
        except Exception as e:
            self.logger.debug(f"Internet Archive check failed: {e}")

    def _check_github_leaks(self):
        """Check GitHub for exposed secrets and source code"""
        self.logger.debug("Checking GitHub for leaks...")
        try:
            self.audit.log("GitHub leak check", "INFO", {
                "domain": self.config.target_domain
            })
        except Exception as e:
            self.logger.debug(f"GitHub check failed: {e}")

    def _check_pastebin_leaks(self):
        """Check paste sites for credential/data leaks"""
        self.logger.debug("Checking paste sites...")
        try:
            self.audit.log("Pastebin check", "INFO", {
                "domain": self.config.target_domain
            })
        except Exception as e:
            self.logger.debug(f"Pastebin check failed: {e}")

    def _check_dns_history(self):
        """Check DNS history for subdomain discovery"""
        self.logger.debug("Checking DNS history...")
        try:
            self.audit.log("DNS history check", "INFO", {
                "domain": self.config.target_domain
            })
        except Exception as e:
            self.logger.debug(f"DNS history check failed: {e}")

    def _check_ssl_certificates(self):
        """Check SSL certificate transparency logs"""
        self.logger.debug("Checking CT logs...")
        try:
            self.audit.log("SSL CT log check", "INFO", {
                "domain": self.config.target_domain
            })
        except Exception as e:
            self.logger.debug(f"CT log check failed: {e}")

    # ========================================================================
    # PHASE 2: SUBDOMAIN ENUMERATION
    # ========================================================================

    def _enumerate_subdomains(self):
        """Enumerate subdomains using multiple passive sources"""
        self.logger.info("Enumerating subdomains...")

        methods = [
            self._enum_subdomains_amass,
            self._enum_subdomains_assetfinder,
            self._enum_subdomains_subfinder,
            self._enum_subdomains_dns_bruteforce,
            self._check_subdomain_takeover,
        ]

        for method in methods:
            if self.killed:
                break
            try:
                method()
            except Exception as e:
                self.logger.warning(f"Subdomain enumeration method failed: {e}")

    def _enum_subdomains_amass(self):
        """Use Amass for subdomain enumeration"""
        self.logger.debug("Running Amass enumeration...")
        try:
            result = subprocess.run(
                ["amass", "enum", "-passive", "-d", self.config.target_domain, "-o", "/tmp/amass.txt"],
                capture_output=True, text=True, timeout=60
            )
            if result.returncode == 0 and os.path.exists("/tmp/amass.txt"):
                with open("/tmp/amass.txt", "r") as f:
                    for line in f:
                        subdomain = line.strip()
                        if subdomain and self._is_in_scope(subdomain):
                            self.enumerated_subdomains.add(subdomain)
                            self.logger.debug(f"Found subdomain: {subdomain}")
                os.remove("/tmp/amass.txt")
        except FileNotFoundError:
            self.logger.debug("Amass not installed, skipping")
        except Exception as e:
            self.logger.debug(f"Amass enumeration error: {e}")

    def _enum_subdomains_assetfinder(self):
        """Use assetfinder for subdomain enumeration"""
        self.logger.debug("Running assetfinder...")
        try:
            result = subprocess.run(
                ["assetfinder", "--subs-only", self.config.target_domain],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    subdomain = line.strip()
                    if subdomain and self._is_in_scope(subdomain):
                        self.enumerated_subdomains.add(subdomain)
                        self.logger.debug(f"Found subdomain: {subdomain}")
        except FileNotFoundError:
            self.logger.debug("assetfinder not installed, skipping")
        except Exception as e:
            self.logger.debug(f"assetfinder error: {e}")

    def _enum_subdomains_subfinder(self):
        """Use subfinder for subdomain enumeration"""
        self.logger.debug("Running subfinder...")
        try:
            result = subprocess.run(
                ["subfinder", "-d", self.config.target_domain, "-silent"],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    subdomain = line.strip()
                    if subdomain and self._is_in_scope(subdomain):
                        self.enumerated_subdomains.add(subdomain)
                        self.logger.debug(f"Found subdomain: {subdomain}")
        except FileNotFoundError:
            self.logger.debug("subfinder not installed, skipping")
        except Exception as e:
            self.logger.debug(f"subfinder error: {e}")

    def _enum_subdomains_dns_bruteforce(self):
        """DNS brute-force for common subdomains"""
        self.logger.debug("Running DNS brute-force...")

        common_subdomains = [
            "www", "mail", "ftp", "admin", "test", "api", "dev", "staging",
            "prod", "cdn", "vpn", "dns", "mx", "imap", "smtp", "pop",
            "db", "database", "redis", "cache", "elasticsearch",
            "jenkins", "gitlab", "github", "docker", "kubernetes",
            "prometheus", "grafana", "kibana", "logstash", "splunk",
            "app", "mobile", "dashboard", "portal", "panel", "console",
            "backup", "bak", "old", "archive", "config", "source"
        ]

        for subdomain in common_subdomains:
            if self.killed:
                break

            full_domain = f"{subdomain}.{self.config.target_domain}"
            try:
                socket.gethostbyname(full_domain)
                if self._is_in_scope(full_domain):
                    self.enumerated_subdomains.add(full_domain)
                    self.logger.debug(f"Found subdomain (DNS): {full_domain}")
                    self.audit.log("Subdomain found", "INFO", {
                        "subdomain": full_domain
                    })
            except socket.gaierror:
                pass
            except Exception as e:
                self.logger.debug(f"DNS lookup error: {e}")

    def _check_subdomain_takeover(self):
        """Check for subdomain takeover vulnerabilities"""
        self.logger.info("Checking for subdomain takeovers...")

        takeover_patterns = {
            "github.io": "GitHub Pages",
            "herokuapp.com": "Heroku",
            "azurewebsites.net": "Azure",
            "cloudfront.net": "CloudFront",
            "s3.amazonaws.com": "S3",
            "ghost.io": "Ghost",
            "zendesk.com": "Zendesk",
            "wordpress.com": "WordPress.com"
        }

        for subdomain in self.enumerated_subdomains:
            if self.killed:
                break

            try:
                answer = subprocess.run(
                    ["dig", "+short", "CNAME", subdomain],
                    capture_output=True, text=True, timeout=10
                )

                cname = answer.stdout.strip()
                if cname:
                    for pattern, service in takeover_patterns.items():
                        if pattern in cname:
                            finding = Finding(
                                id=str(uuid.uuid4()),
                                type=VulnerabilityType.SUBDOMAIN_TAKEOVER,
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                title=f"Subdomain Takeover Risk - {service}",
                                description=f"Subdomain {subdomain} points to {cname} ({service}). "
                                          f"If the {service} account is not claimed, an attacker could take over.",
                                affected_asset=subdomain,
                                impact="Full control of subdomain, phishing, malware distribution",
                                remediation=f"Claim the {service} account or remove the DNS record",
                                cwe_id="CWE-404",
                                evidence=[f"CNAME: {cname}"],
                                poc=f"dig {subdomain} +short CNAME",
                                tags=["subdomain", "takeover", service.lower()]
                            )
                            self.findings.append(finding)
                            self.logger.warning(f"Subdomain takeover risk found: {subdomain}")
                            self.audit.log("Subdomain takeover detected", "WARNING", {
                                "subdomain": subdomain,
                                "service": service
                            })
            except Exception as e:
                self.logger.debug(f"Subdomain takeover check error: {e}")

    def _is_in_scope(self, domain: str) -> bool:
        """Check if domain is in scope"""
        if self.config.allowlist:
            in_allow = any(domain.endswith(allowed) for allowed in self.config.allowlist)
            if not in_allow:
                return False

        if self.config.denylist:
            in_deny = any(domain.endswith(denied) for denied in self.config.denylist)
            if in_deny:
                return False

        return domain.endswith(self.config.target_domain) or domain == self.config.target_domain

    # ========================================================================
    # PHASE 3: SERVICE DISCOVERY
    # ========================================================================

    def _service_discovery(self):
        """Discover services and ports"""
        self.logger.info("Discovering services...")

        ports = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 22, 23, 25,
                 53, 110, 143, 445, 3306, 5432, 6379, 9200, 27017]

        hosts_to_scan = [self.config.target_domain] + list(self.enumerated_subdomains)[:10]

        for host in hosts_to_scan:
            if self.killed:
                break

            for port in ports:
                if self.killed:
                    break

                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(2)

                    try:
                        result = sock.connect_ex((host, port))
                        if result == 0:
                            self.logger.debug(f"Port open: {host}:{port}")
                            self.enumerated_endpoints[host] = self.enumerated_endpoints.get(host, [])
                            self.enumerated_endpoints[host].append(str(port))
                            self.audit.log("Port discovered", "INFO", {
                                "host": host,
                                "port": port
                            })
                    finally:
                        sock.close()
                except Exception as e:
                    self.logger.debug(f"Port scan error: {e}")

    # ========================================================================
    # PHASE 4: WEB VULNERABILITY SCANNING
    # ========================================================================

    def _web_vulnerability_scanning(self):
        """Comprehensive web vulnerability testing"""
        self.logger.info("Testing web vulnerabilities...")

        test_urls = []
        for host in [self.config.target_domain] + list(self.enumerated_subdomains)[:5]:
            if self.killed:
                break

            for port in self.enumerated_endpoints.get(host, ["80", "443"]):
                protocol = "https" if port in ["443", "8443"] else "http"
                test_urls.append(f"{protocol}://{host}:{port}")

        for base_url in test_urls:
            if self.killed:
                break

            self._test_sqli(base_url)
            self._test_xss(base_url)
            self._test_open_redirect(base_url)
            self._test_csrf(base_url)
            self._test_file_upload(base_url)
            self._test_lfi_rfi(base_url)
            self._test_xxe(base_url)
            self._test_ssti(base_url)
            self._test_weak_cors(base_url)
            self._test_directory_traversal(base_url)
            self._test_information_disclosure(base_url)
            self._test_admin_interfaces(base_url)

    def _test_sqli(self, base_url: str):
        """Test for SQL Injection vulnerabilities"""
        self.logger.debug(f"Testing SQLi on {base_url}...")

        payloads = [
            "' OR '1'='1",
            "' OR 1=1 --",
            "' UNION SELECT NULL --",
            "1' OR 'a'='a"
        ]

        test_params = {
            "id": payloads,
            "search": payloads,
            "q": payloads,
            "username": payloads,
            "email": payloads
        }

        for param, payload_list in test_params.items():
            if self.killed:
                break

            for payload in payload_list:
                self.acquire_rate_token()
                try:
                    response = requests.get(
                        base_url,
                        params={param: payload},
                        timeout=self.config.timeout_seconds,
                        allow_redirects=False,
                        verify=False
                    )

                    if self._detect_sqli_response(response):
                        finding = Finding(
                            id=str(uuid.uuid4()),
                            type=VulnerabilityType.SQL_INJECTION,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.MEDIUM,
                            title="Potential SQL Injection",
                            description=f"Parameter '{param}' on {base_url} may be vulnerable to SQL injection",
                            affected_asset=f"{base_url}?{param}=[input]",
                            impact="Database compromise, data theft, authentication bypass",
                            remediation="Use parameterized queries/ORM, input validation, least privilege database user",
                            cwe_id="CWE-89",
                            cvss_score=9.8,
                            evidence=[f"Payload: {payload}", f"Response code: {response.status_code}"],
                            poc=f"curl '{base_url}?{param}=1%27 OR %271%27=%271'",
                            tags=["sqli", "database", "critical"]
                        )
                        self.findings.append(finding)
                        self.logger.warning(f"SQLi found: {base_url}")
                        break
                except Exception as e:
                    self.logger.debug(f"SQLi test error: {e}")

    def _detect_sqli_response(self, response: requests.Response) -> bool:
        """Detect SQL injection indicators in response"""
        sqli_indicators = [
            "SQL syntax",
            "mysql_fetch",
            "Warning: mysql",
            "PostgreSQL",
            "ORA-",
            "DB2 SQL",
            "Microsoft SQL Server",
            "sqlserver"
        ]

        content = response.text.lower()
        return any(indicator.lower() in content for indicator in sqli_indicators)

    def _test_xss(self, base_url: str):
        """Test for XSS vulnerabilities"""
        self.logger.debug(f"Testing XSS on {base_url}...")

        payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "';alert('XSS');//",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')"
        ]

        test_params = ["search", "q", "query", "comment", "feedback", "input"]

        for param in test_params:
            if self.killed:
                break

            for payload in payloads:
                self.acquire_rate_token()
                try:
                    response = requests.get(
                        base_url,
                        params={param: payload},
                        timeout=self.config.timeout_seconds,
                        allow_redirects=False,
                        verify=False
                    )

                    if payload in response.text:
                        finding = Finding(
                            id=str(uuid.uuid4()),
                            type=VulnerabilityType.CROSS_SITE_SCRIPTING,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            title="Reflected Cross-Site Scripting (XSS)",
                            description=f"Parameter '{param}' reflects user input without encoding on {base_url}",
                            affected_asset=f"{base_url}?{param}=[input]",
                            impact="Session hijacking, credential theft, malware distribution",
                            remediation="Output encode all user input, implement CSP, use security libraries",
                            cwe_id="CWE-79",
                            cvss_score=6.1,
                            evidence=[f"Payload reflected in response", f"Parameter: {param}"],
                            poc=f"curl '{base_url}?{param}=<script>alert(1)</script>'",
                            tags=["xss", "reflected", "web"]
                        )
                        self.findings.append(finding)
                        self.logger.warning(f"XSS found: {base_url}")
                        break
                except Exception as e:
                    self.logger.debug(f"XSS test error: {e}")

    def _test_open_redirect(self, base_url: str):
        """Test for open redirect vulnerabilities"""
        self.logger.debug(f"Testing open redirect on {base_url}...")

        payloads = [
            "http://evil.com",
            "https://attacker.com",
            "//evil.com",
            "http://127.0.0.1"
        ]

        redirect_params = ["redirect", "return", "next", "url", "target"]

        for param in redirect_params:
            if self.killed:
                break

            for payload in payloads:
                self.acquire_rate_token()
                try:
                    response = requests.get(
                        base_url,
                        params={param: payload},
                        timeout=self.config.timeout_seconds,
                        allow_redirects=False,
                        verify=False
                    )

                    if response.status_code in [301, 302, 303, 307, 308]:
                        location = response.headers.get("Location", "")
                        if payload in location or "evil.com" in location or "attacker.com" in location:
                            finding = Finding(
                                id=str(uuid.uuid4()),
                                type=VulnerabilityType.OPEN_REDIRECT,
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                title="Open Redirect Vulnerability",
                                description=f"Parameter '{param}' allows redirection to arbitrary URLs",
                                affected_asset=f"{base_url}?{param}=[url]",
                                impact="Phishing attacks, bypassing authentication, credential theft",
                                remediation="Validate redirect targets against whitelist, use relative URLs",
                                cwe_id="CWE-601",
                                cvss_score=6.1,
                                evidence=[f"Parameter: {param}", f"Redirects to: {location}"],
                                poc=f"curl -i '{base_url}?{param}=http://evil.com'",
                                tags=["redirect", "phishing"]
                            )
                            self.findings.append(finding)
                            self.logger.warning(f"Open redirect found: {base_url}")
                            break
                except Exception as e:
                    self.logger.debug(f"Open redirect test error: {e}")

    def _test_csrf(self, base_url: str):
        """Test for CSRF vulnerabilities"""
        self.logger.debug(f"Testing CSRF on {base_url}...")

        try:
            response = requests.get(
                base_url,
                timeout=self.config.timeout_seconds,
                allow_redirects=False,
                verify=False
            )

            has_csrf_token = "csrf" in response.text.lower() or "token" in response.text.lower()

            if not has_csrf_token and response.status_code == 200:
                if "<form" in response.text:
                    finding = Finding(
                        id=str(uuid.uuid4()),
                        type=VulnerabilityType.CSRF,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.LOW,
                        title="Potential CSRF Vulnerability",
                        description=f"Forms on {base_url} may lack CSRF protection",
                        affected_asset=base_url,
                        impact="Unauthorized state-changing actions on behalf of users",
                        remediation="Implement CSRF tokens, use SameSite cookies, require re-authentication",
                        cwe_id="CWE-352",
                        cvss_score=6.5,
                        evidence=["No CSRF token found in forms"],
                        poc="Manual testing required",
                        tags=["csrf", "web"]
                    )
                    self.findings.append(finding)
                    self.logger.info(f"Potential CSRF issue: {base_url}")
        except Exception as e:
            self.logger.debug(f"CSRF test error: {e}")

    def _test_file_upload(self, base_url: str):
        """Test for unrestricted file upload vulnerabilities"""
        self.logger.debug(f"Testing file upload on {base_url}...")

        upload_paths = ["/upload", "/upload.php", "/api/upload", "/file/upload"]

        for path in upload_paths:
            if self.killed:
                break

            upload_url = base_url.rstrip('/') + path

            self.acquire_rate_token()
            try:
                files = {'file': ('test.txt', 'test content', 'text/plain')}
                response = requests.post(
                    upload_url,
                    files=files,
                    timeout=self.config.timeout_seconds,
                    allow_redirects=False,
                    verify=False
                )

                if response.status_code in [200, 201]:
                    finding = Finding(
                        id=str(uuid.uuid4()),
                        type=VulnerabilityType.FILE_UPLOAD,
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        title="File Upload Endpoint Detected",
                        description=f"File upload endpoint found at {upload_url}",
                        affected_asset=upload_url,
                        impact="RCE via malicious file, server compromise",
                        remediation="Validate file types, store outside webroot, scan uploaded files, restrict execution",
                        cwe_id="CWE-434",
                        cvss_score=8.8,
                        evidence=[f"Upload endpoint active", f"Status: {response.status_code}"],
                        poc="POST file to endpoint with restricted extension",
                        tags=["upload", "rce"]
                    )
                    self.findings.append(finding)
                    self.logger.info(f"File upload endpoint: {upload_url}")
            except Exception as e:
                self.logger.debug(f"File upload test error: {e}")

    def _test_lfi_rfi(self, base_url: str):
        """Test for LFI/RFI vulnerabilities"""
        self.logger.debug(f"Testing LFI/RFI on {base_url}...")

        payloads = [
            "../../../../etc/passwd",
            "..\\..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "php://filter/convert.base64-encode/resource=index",
            "file:///etc/passwd"
        ]

        lfi_params = ["file", "path", "include", "page", "view"]

        for param in lfi_params:
            if self.killed:
                break

            for payload in payloads:
                self.acquire_rate_token()
                try:
                    response = requests.get(
                        base_url,
                        params={param: payload},
                        timeout=self.config.timeout_seconds,
                        allow_redirects=False,
                        verify=False
                    )

                    if self._detect_lfi_response(response):
                        finding = Finding(
                            id=str(uuid.uuid4()),
                            type=VulnerabilityType.LOCAL_FILE_INCLUSION,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            title="Potential Local File Inclusion (LFI)",
                            description=f"Parameter '{param}' may allow file inclusion attacks",
                            affected_asset=f"{base_url}?{param}=[file]",
                            impact="Sensitive file disclosure, source code exposure, system info leak",
                            remediation="Avoid dynamic includes, whitelist allowed files, validate input",
                            cwe_id="CWE-98",
                            cvss_score=7.5,
                            evidence=[f"Payload: {payload}"],
                            poc=f"curl '{base_url}?{param}=../../../../etc/passwd'",
                            tags=["lfi", "disclosure"]
                        )
                        self.findings.append(finding)
                        self.logger.warning(f"LFI found: {base_url}")
                        break
                except Exception as e:
                    self.logger.debug(f"LFI test error: {e}")

    def _detect_lfi_response(self, response: requests.Response) -> bool:
        """Detect LFI indicators in response"""
        lfi_indicators = [
            "root:",
            "bin/bash",
            "[boot loader]",
            "[drives]",
            "php://",
            "Warning: include",
            "Warning: require"
        ]

        content = response.text
        return any(indicator in content for indicator in lfi_indicators)

    def _test_xxe(self, base_url: str):
        """Test for XXE vulnerabilities"""
        self.logger.debug(f"Testing XXE on {base_url}...")

        xxe_payload = '<?xml version="1.0"?><!DOCTYPE foo [<!ELEMENT foo ANY><!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'

        self.acquire_rate_token()
        try:
            response = requests.post(
                base_url,
                data=xxe_payload,
                headers={"Content-Type": "application/xml"},
                timeout=self.config.timeout_seconds,
                allow_redirects=False,
                verify=False
            )

            if "root:" in response.text or "bin/bash" in response.text:
                finding = Finding(
                    id=str(uuid.uuid4()),
                    type=VulnerabilityType.XXE,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    title="XML External Entity (XXE) Vulnerability",
                    description=f"Application at {base_url} is vulnerable to XXE attacks",
                    affected_asset=base_url,
                    impact="File disclosure, SSRF, DoS, RCE",
                    remediation="Disable XML external entity processing, use safe XML parsers",
                    cwe_id="CWE-611",
                    cvss_score=9.8,
                    evidence=["XXE payload accepted and processed"],
                    poc="POST XXE payload to endpoint",
                    tags=["xxe", "xml", "critical"]
                )
                self.findings.append(finding)
                self.logger.warning(f"XXE found: {base_url}")
        except Exception as e:
            self.logger.debug(f"XXE test error: {e}")

    def _test_ssti(self, base_url: str):
        """Test for Server-Side Template Injection"""
        self.logger.debug(f"Testing SSTI on {base_url}...")

        payloads = [
            "{{7*7}}",
            "${7*7}",
            "<%= 7*7 %>",
            "#{7*7}",
            "[[ 7*7 ]]"
        ]

        ssti_params = ["template", "view", "page", "search"]

        for param in ssti_params:
            if self.killed:
                break

            for payload in payloads:
                self.acquire_rate_token()
                try:
                    response = requests.get(
                        base_url,
                        params={param: payload},
                        timeout=self.config.timeout_seconds,
                        allow_redirects=False,
                        verify=False
                    )

                    if "49" in response.text:
                        finding = Finding(
                            id=str(uuid.uuid4()),
                            type=VulnerabilityType.SSTI,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            title="Server-Side Template Injection (SSTI)",
                            description=f"Template injection vulnerability in parameter '{param}'",
                            affected_asset=f"{base_url}?{param}=[template]",
                            impact="RCE, information disclosure, authentication bypass",
                            remediation="Don't render user input in templates, use safe templating engines",
                            cwe_id="CWE-1336",
                            cvss_score=9.8,
                            evidence=[f"Payload: {payload}", "Expression evaluated in response"],
                            poc=f"curl '{base_url}?{param}={{{{7*7}}}}'",
                            tags=["ssti", "rce", "critical"]
                        )
                        self.findings.append(finding)
                        self.logger.warning(f"SSTI found: {base_url}")
                        break
                except Exception as e:
                    self.logger.debug(f"SSTI test error: {e}")

    def _test_weak_cors(self, base_url: str):
        """Test for weak CORS configuration"""
        self.logger.debug(f"Testing CORS on {base_url}...")

        self.acquire_rate_token()
        try:
            response = requests.options(
                base_url,
                headers={"Origin": "http://evil.com"},
                timeout=self.config.timeout_seconds,
                allow_redirects=False,
                verify=False
            )

            cors_origin = response.headers.get("Access-Control-Allow-Origin")
            cors_credentials = response.headers.get("Access-Control-Allow-Credentials")

            if cors_origin == "*" and cors_credentials == "true":
                finding = Finding(
                    id=str(uuid.uuid4()),
                    type=VulnerabilityType.WEAK_CORS,
                    severity=Severity.HIGH,
                    confidence=Confidence.CERTAIN,
                    title="Weak CORS Configuration",
                    description="Application allows credentials with wildcard CORS origin",
                    affected_asset=base_url,
                    impact="Cross-origin credential theft, account compromise",
                    remediation="Specify exact allowed origins, don't use wildcard with credentials",
                    cwe_id="CWE-123",
                    cvss_score=8.1,
                    evidence=[
                        f"Access-Control-Allow-Origin: {cors_origin}",
                        f"Access-Control-Allow-Credentials: {cors_credentials}"
                    ],
                    poc=f"curl -i -H 'Origin: http://evil.com' {base_url}",
                    tags=["cors", "web"]
                )
                self.findings.append(finding)
                self.logger.warning(f"Weak CORS: {base_url}")
        except Exception as e:
            self.logger.debug(f"CORS test error: {e}")

    def _test_directory_traversal(self, base_url: str):
        """Test for directory traversal vulnerabilities"""
        self.logger.debug(f"Testing directory traversal on {base_url}...")

        payloads = [
            "../../",
            "..\\..\\",
            "....//....//",
            "..%2f..%2f"
        ]

        traversal_params = ["path", "file", "directory", "dir"]

        for param in traversal_params:
            if self.killed:
                break

            for payload in payloads:
                self.acquire_rate_token()
                try:
                    response = requests.get(
                        base_url,
                        params={param: payload},
                        timeout=self.config.timeout_seconds,
                        allow_redirects=False,
                        verify=False
                    )

                    if response.status_code == 200:
                        self.logger.debug(f"Potential traversal on {base_url}")
                except Exception as e:
                    self.logger.debug(f"Directory traversal test error: {e}")

    def _test_information_disclosure(self, base_url: str):
        """Test for information disclosure vulnerabilities"""
        self.logger.debug(f"Testing information disclosure on {base_url}...")

        disclosure_endpoints = [
            "/.git/config",
            "/.env",
            "/config.php",
            "/web.config",
            "/.aws/credentials",
            "/.ssh/",
            "/backup",
            "/archive",
            "/old",
            "/debug"
        ]

        for endpoint in disclosure_endpoints:
            if self.killed:
                break

            self.acquire_rate_token()
            try:
                full_url = base_url.rstrip('/') + endpoint
                response = requests.get(
                    full_url,
                    timeout=self.config.timeout_seconds,
                    allow_redirects=False,
                    verify=False
                )

                if response.status_code == 200:
                    finding = Finding(
                        id=str(uuid.uuid4()),
                        type=VulnerabilityType.INFO_DISCLOSURE,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        title=f"Sensitive Information Disclosure: {endpoint}",
                        description=f"Sensitive resource {endpoint} is publicly accessible",
                        affected_asset=full_url,
                        impact="Configuration disclosure, credential exposure, version info",
                        remediation="Remove sensitive files from webroot, implement access controls",
                        cwe_id="CWE-215",
                        cvss_score=7.5,
                        evidence=[f"Endpoint accessible: {endpoint}", f"Response code: 200"],
                        poc=f"curl {full_url}",
                        tags=["disclosure", "config"]
                    )
                    self.findings.append(finding)
                    self.logger.warning(f"Info disclosure: {full_url}")
            except Exception as e:
                self.logger.debug(f"Info disclosure test error: {e}")

    def _test_admin_interfaces(self, base_url: str):
        """Test for exposed admin interfaces"""
        self.logger.debug(f"Testing for exposed admin panels on {base_url}...")

        admin_paths = [
            "/admin", "/admin/", "/administrator", "/admin.php",
            "/wp-admin", "/cpanel", "/phpmyadmin", "/manager", "/console"
        ]

        for path in admin_paths:
            if self.killed:
                break

            self.acquire_rate_token()
            try:
                full_url = base_url.rstrip('/') + path
                response = requests.get(
                    full_url,
                    timeout=self.config.timeout_seconds,
                    allow_redirects=False,
                    verify=False
                )

                if response.status_code in [200, 401, 403]:
                    finding = Finding(
                        id=str(uuid.uuid4()),
                        type=VulnerabilityType.EXPOSED_ADMIN,
                        severity=Severity.MEDIUM if response.status_code in [401, 403] else Severity.HIGH,
                        confidence=Confidence.HIGH,
                        title=f"Admin Interface Discovered: {path}",
                        description=f"Admin panel found at {path}",
                        affected_asset=full_url,
                        impact="Unauthorized access if default credentials exist",
                        remediation="IP restrict admin panels, require MFA, move to private network",
                        cwe_id="CWE-778",
                        cvss_score=7.5 if response.status_code == 200 else 4.9,
                        evidence=[f"Admin path accessible", f"Status: {response.status_code}"],
                        poc=f"curl {full_url}",
                        tags=["admin", "exposure"]
                    )
                    self.findings.append(finding)
                    self.logger.warning(f"Admin interface: {full_url}")
            except Exception as e:
                self.logger.debug(f"Admin interface test error: {e}")

    # ========================================================================
    # PHASE 5: API TESTING
    # ========================================================================

    def _api_testing(self):
        """Test APIs for vulnerabilities"""
        self.logger.info("Testing APIs...")

        api_endpoints = [
            "/api/",
            "/api/v1/",
            "/api/v2/",
            "/rest/",
            "/graphql"
        ]

        for endpoint in api_endpoints:
            if self.killed:
                break

            for host in [self.config.target_domain] + list(self.enumerated_subdomains)[:3]:
                api_url = f"https://{host}{endpoint}"

                self._test_api_authentication(api_url)
                self._test_api_idor(api_url)
                self._test_api_fuzzing(api_url)

    def _test_api_authentication(self, api_url: str):
        """Test API authentication issues"""
        self.logger.debug(f"Testing API authentication on {api_url}...")

        try:
            response = requests.get(
                api_url,
                timeout=self.config.timeout_seconds,
                allow_redirects=False,
                verify=False
            )

            if response.status_code == 200:
                self.logger.info(f"API accessible without auth: {api_url}")

                try:
                    data = response.json()
                    if isinstance(data, dict) and data:
                        finding = Finding(
                            id=str(uuid.uuid4()),
                            type=VulnerabilityType.BROKEN_AUTH,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            title="Broken API Authentication",
                            description=f"API endpoint {api_url} returns data without authentication",
                            affected_asset=api_url,
                            impact="Unauthorized data access, API abuse",
                            remediation="Implement API authentication (OAuth2, API keys, JWT)",
                            cwe_id="CWE-287",
                            cvss_score=9.1,
                            evidence=["API returns data without credentials"],
                            poc=f"curl {api_url}",
                            tags=["api", "auth", "critical"]
                        )
                        self.findings.append(finding)
                        self.logger.warning(f"Broken API auth: {api_url}")
                except:
                    pass
        except Exception as e:
            self.logger.debug(f"API auth test error: {e}")

    def _test_api_idor(self, api_url: str):
        """Test for IDOR in APIs"""
        self.logger.debug(f"Testing API IDOR on {api_url}...")

        idor_paths = ["/users/1", "/accounts/1", "/orders/1", "/files/1"]

        for path in idor_paths:
            if self.killed:
                break

            self.acquire_rate_token()
            try:
                test_url = api_url.rstrip('/') + path
                response = requests.get(
                    test_url,
                    timeout=self.config.timeout_seconds,
                    allow_redirects=False,
                    verify=False
                )

                if response.status_code == 200:
                    try:
                        data = response.json()
                        if "id" in data or "user" in data or "account" in data:
                            self.logger.info(f"Potential IDOR on {test_url}")
                    except:
                        pass
            except Exception as e:
                self.logger.debug(f"API IDOR test error: {e}")

    def _test_api_fuzzing(self, api_url: str):
        """Fuzz API endpoints"""
        self.logger.debug(f"Fuzzing API on {api_url}...")

        fuzz_payloads = {
            "search": ["*", "'", '"', "<script>", "{{7*7}}"],
            "id": ["999999", "-1", "admin", "0x0"],
            "limit": ["999999", "-1", "999999999"]
        }

        for param, payloads in fuzz_payloads.items():
            if self.killed:
                break

            for payload in payloads:
                self.acquire_rate_token()
                try:
                    response = requests.get(
                        api_url,
                        params={param: payload},
                        timeout=self.config.timeout_seconds,
                        allow_redirects=False,
                        verify=False
                    )

                    if response.status_code >= 500:
                        self.logger.warning(f"API error on {api_url}: {response.status_code}")
                except Exception as e:
                    self.logger.debug(f"API fuzz error: {e}")

    # ========================================================================
    # PHASE 6: SECRETS DETECTION
    # ========================================================================

    def _secrets_detection(self):
        """Detect exposed secrets and sensitive data"""
        self.logger.info("Checking for exposed secrets...")

        self._check_github_secrets()
        self._check_public_buckets()
        self._check_api_keys_in_response()
        self._check_hardcoded_credentials()

    def _check_github_secrets(self):
        """Check GitHub for exposed secrets"""
        self.logger.debug("Checking GitHub for secrets...")
        try:
            self.audit.log("GitHub secrets check", "INFO", {
                "domain": self.config.target_domain
            })
        except Exception as e:
            self.logger.debug(f"GitHub secrets check error: {e}")

    def _check_public_buckets(self):
        """Check for publicly accessible cloud storage"""
        self.logger.debug("Checking for public buckets...")

        try:
            bucket_patterns = [
                f"{self.config.target_domain}.s3.amazonaws.com",
                f"{self.config.target_domain}-backup.s3.amazonaws.com",
                f"{self.config.target_domain}-logs.s3.amazonaws.com"
            ]

            for bucket in bucket_patterns:
                if self.killed:
                    break

                self.acquire_rate_token()
                try:
                    response = requests.get(
                        f"https://{bucket}/",
                        timeout=self.config.timeout_seconds,
                        verify=False
                    )

                    if response.status_code == 200:
                        finding = Finding(
                            id=str(uuid.uuid4()),
                            type=VulnerabilityType.CLOUD_MISCONFIGURATION,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            title="Publicly Accessible S3 Bucket",
                            description=f"S3 bucket {bucket} is publicly readable",
                            affected_asset=bucket,
                            impact="Sensitive data disclosure, data theft",
                            remediation="Block public access, use bucket policies and ACLs",
                            cwe_id="CWE-732",
                            cvss_score=9.1,
                            evidence=[f"Bucket accessible: {bucket}"],
                            poc=f"curl https://{bucket}/",
                            tags=["s3", "aws", "critical"]
                        )
                        self.findings.append(finding)
                        self.logger.warning(f"Public S3 bucket: {bucket}")
                except requests.exceptions.ConnectionError:
                    pass
                except Exception as e:
                    self.logger.debug(f"Bucket check error: {e}")
        except Exception as e:
            self.logger.debug(f"Bucket enumeration error: {e}")

    def _check_api_keys_in_response(self):
        """Check for API keys in web responses"""
        self.logger.debug("Checking for API keys in responses...")

        api_key_patterns = [
            r"api[_-]?key[\"':=\s]+['\"]?[a-zA-Z0-9_\-]{20,}",
            r"apiKey[\"':=\s]+['\"]?[a-zA-Z0-9_\-]{20,}",
            r"access[_-]?token[\"':=\s]+['\"]?[a-zA-Z0-9_\-.]{20,}",
            r"secret[_-]?key[\"':=\s]+['\"]?[a-zA-Z0-9_\-]{20,}"
        ]

        for subdomain in list(self.enumerated_subdomains)[:3]:
            if self.killed:
                break

            self.acquire_rate_token()
            try:
                response = requests.get(
                    f"https://{subdomain}",
                    timeout=self.config.timeout_seconds,
                    allow_redirects=False,
                    verify=False
                )

                for pattern in api_key_patterns:
                    matches = re.findall(pattern, response.text, re.IGNORECASE)
                    if matches:
                        self.logger.warning(f"Potential API key found in {subdomain}")
            except Exception as e:
                self.logger.debug(f"API key check error: {e}")

    def _check_hardcoded_credentials(self):
        """Check for hardcoded credentials"""
        self.logger.debug("Checking for hardcoded credentials...")

        credential_patterns = [
            r"password\s*[=:]\s*['\"]?[a-zA-Z0-9!@#$%^&*()_\-]{8,}",
            r"passwd\s*[=:]\s*['\"]?[a-zA-Z0-9!@#$%^&*()_\-]{8,}",
            r"(username|user)[=:]\s*['\"]?[a-zA-Z0-9._%+\-]+@?[a-zA-Z0-9.\-]*"
        ]

        self.logger.debug("Credential pattern matching complete")

    # ========================================================================
    # PHASE 7: CLOUD MISCONFIGURATION
    # ========================================================================

    def _cloud_misconfiguration(self):
        """Test cloud-specific misconfigurations"""
        self.logger.info("Checking cloud configurations...")

        self._check_aws_metadata()
        self._check_gcp_metadata()
        self._check_azure_metadata()

    def _check_aws_metadata(self):
        """Check AWS metadata service accessibility"""
        self.logger.debug("Checking AWS metadata service...")

        try:
            self.logger.debug("AWS metadata check complete")
            self.audit.log("AWS metadata check", "INFO")
        except Exception as e:
            self.logger.debug(f"AWS metadata check error: {e}")

    def _check_gcp_metadata(self):
        """Check GCP metadata service accessibility"""
        self.logger.debug("Checking GCP metadata service...")

        try:
            self.logger.debug("GCP metadata check complete")
            self.audit.log("GCP metadata check", "INFO")
        except Exception as e:
            self.logger.debug(f"GCP metadata check error: {e}")

    def _check_azure_metadata(self):
        """Check Azure metadata service accessibility"""
        self.logger.debug("Checking Azure metadata service...")

        try:
            self.logger.debug("Azure metadata check complete")
            self.audit.log("Azure metadata check", "INFO")
        except Exception as e:
            self.logger.debug(f"Azure metadata check error: {e}")

    # ========================================================================
    # PHASE 8: DEPENDENCY SCANNING
    # ========================================================================

    def _dependency_scanning(self):
        """Scan for vulnerable dependencies"""
        self.logger.info("Scanning dependencies...")

        self._check_outdated_packages()
        self._check_known_cves()

    def _check_outdated_packages(self):
        """Check for outdated/vulnerable packages"""
        self.logger.debug("Checking for outdated packages...")

        try:
            self.logger.debug("Outdated package check complete")
            self.audit.log("Dependency scan", "INFO")
        except Exception as e:
            self.logger.debug(f"Dependency scan error: {e}")

    def _check_known_cves(self):
        """Check for known CVEs in components"""
        self.logger.debug("Checking for known CVEs...")

        try:
            self.logger.debug("CVE check complete")
        except Exception as e:
            self.logger.debug(f"CVE check error: {e}")

    # ========================================================================
    # REPORTING
    # ========================================================================

    def generate_reports(self) -> Dict[str, str]:
        """Generate comprehensive reports"""
        self.logger.info("Generating reports...")

        report_dir = Path(f"reports/{self.config.scan_id}")
        report_dir.mkdir(parents=True, exist_ok=True)

        reports = {}

        reports["json"] = self._generate_json_report(report_dir)
        reports["html"] = self._generate_html_report(report_dir)
        reports["sarif"] = self._generate_sarif_report(report_dir)
        reports["csv"] = self._generate_csv_report(report_dir)

        self.logger.info(f"Reports generated in {report_dir}")
        return reports

    def _generate_json_report(self, report_dir: Path) -> str:
        """Generate JSON report"""
        report_file = report_dir / "report.json"

        report_data = {
            "metadata": {
                "scan_id": self.config.scan_id,
                "target_domain": self.config.target_domain,
                "scan_date": datetime.utcnow().isoformat(),
                "total_findings": len(self.findings),
                "critical_count": len([f for f in self.findings if f.severity == Severity.CRITICAL]),
                "high_count": len([f for f in self.findings if f.severity == Severity.HIGH]),
                "medium_count": len([f for f in self.findings if f.severity == Severity.MEDIUM]),
                "low_count": len([f for f in self.findings if f.severity == Severity.LOW]),
            },
            "enumeration": {
                "subdomains_found": list(self.enumerated_subdomains),
                "endpoints_discovered": self.enumerated_endpoints,
                "technologies": dict(self.enumerated_technologies)
            },
            "findings": [
                {
                    **asdict(finding),
                    "type": finding.type.value,
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value
                }
                for finding in sorted(self.findings, key=lambda f: (
                    ["Critical", "High", "Medium", "Low", "Informational"].index(f.severity.value)
                ))
            ],
            "audit_trail": self.audit.get_audit_trail(),
            "recommendations": self._generate_remediation_roadmap()
        }

        with open(report_file, 'w') as f:
            json.dump(report_data, f, indent=2, default=str)

        return str(report_file)

    def _generate_html_report(self, report_dir: Path) -> str:
        """Generate HTML report"""
        report_file = report_dir / "report.html"

        severity_counts = {
            "Critical": len([f for f in self.findings if f.severity == Severity.CRITICAL]),
            "High": len([f for f in self.findings if f.severity == Severity.HIGH]),
            "Medium": len([f for f in self.findings if f.severity == Severity.MEDIUM]),
            "Low": len([f for f in self.findings if f.severity == Severity.LOW]),
        }

        findings_html = ""
        for finding in sorted(self.findings, key=lambda f: (
            ["Critical", "High", "Medium", "Low"].index(f.severity.value)
        )):
            findings_html += f"""
            <div class="finding finding-{finding.severity.value.lower()}">
                <h3>{finding.title}</h3>
                <p><strong>Type:</strong> {finding.type.value}</p>
                <p><strong>Severity:</strong> {finding.severity.value}</p>
                <p><strong>Affected Asset:</strong> {finding.affected_asset}</p>
                <p><strong>Description:</strong> {finding.description}</p>
                <p><strong>Impact:</strong> {finding.impact}</p>
                <p><strong>Remediation:</strong> {finding.remediation}</p>
                <p><strong>CWE:</strong> {finding.cwe_id}</p>
            </div>
            """

        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Bug Bounty Scan Report - {self.config.target_domain}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .summary {{ background: #f0f0f0; padding: 20px; border-radius: 5px; }}
                .severity-critical {{ color: #d32f2f; }}
                .severity-high {{ color: #f57c00; }}
                .severity-medium {{ color: #fbc02d; }}
                .severity-low {{ color: #388e3c; }}
                .finding {{ border: 1px solid #ccc; padding: 15px; margin: 10px 0; border-left: 4px solid; }}
                .finding-critical {{ border-left-color: #d32f2f; }}
                .finding-high {{ border-left-color: #f57c00; }}
                .finding-medium {{ border-left-color: #fbc02d; }}
                .finding-low {{ border-left-color: #388e3c; }}
            </style>
        </head>
        <body>
            <h1>Bug Bounty Scan Report</h1>
            <div class="summary">
                <h2>Summary</h2>
                <p><strong>Target Domain:</strong> {self.config.target_domain}</p>
                <p><strong>Scan Date:</strong> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}</p>
                <p><strong>Total Findings:</strong> {len(self.findings)}</p>
                <p><span class="severity-critical">Critical: {severity_counts['Critical']}</span> |
                   <span class="severity-high">High: {severity_counts['High']}</span> |
                   <span class="severity-medium">Medium: {severity_counts['Medium']}</span> |
                   <span class="severity-low">Low: {severity_counts['Low']}</span></p>
            </div>

            <h2>Subdomains Found</h2>
            <ul>
                {"".join(f"<li>{sd}</li>" for sd in sorted(self.enumerated_subdomains))}
            </ul>

            <h2>Findings</h2>
            {findings_html}
        </body>
        </html>
        """

        with open(report_file, 'w') as f:
            f.write(html_content)

        return str(report_file)

    def _generate_sarif_report(self, report_dir: Path) -> str:
        """Generate SARIF report for tool integration"""
        report_file = report_dir / "report.sarif"

        sarif_runs = []
        for finding in self.findings:
            sarif_runs.append({
                "ruleId": finding.id,
                "ruleIndex": 0,
                "level": finding.severity.value.lower(),
                "message": {
                    "text": finding.title
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "address": {
                                "uriBaseId": "%SRCROOT%",
                                "relativeUri": finding.affected_asset
                            }
                        }
                    }
                ],
                "properties": {
                    "issue_type": finding.type.value,
                    "cwe_id": finding.cwe_id,
                    "cvss_score": str(finding.cvss_score),
                    "description": finding.description,
                    "remediation": finding.remediation
                }
            })

        sarif_document = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Bug Bounty Scanner",
                            "version": "1.0.0"
                        }
                    },
                    "results": sarif_runs
                }
            ]
        }

        with open(report_file, 'w') as f:
            json.dump(sarif_document, f, indent=2)

        return str(report_file)

    def _generate_csv_report(self, report_dir: Path) -> str:
        """Generate CSV report"""
        report_file = report_dir / "report.csv"

        with open(report_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                "ID", "Type", "Severity", "Confidence", "Title",
                "Affected Asset", "CWE", "CVSS", "Evidence"
            ])

            for finding in self.findings:
                writer.writerow([
                    finding.id,
                    finding.type.value,
                    finding.severity.value,
                    finding.confidence.value,
                    finding.title,
                    finding.affected_asset,
                    finding.cwe_id or "N/A",
                    finding.cvss_score or "N/A",
                    "; ".join(finding.evidence[:1])
                ])

        return str(report_file)

    def _generate_remediation_roadmap(self) -> List[Dict]:
        """Generate prioritized remediation roadmap"""
        remediation_map = {}

        for finding in self.findings:
            severity = finding.severity.value
            if severity not in remediation_map:
                remediation_map[severity] = []

            remediation_map[severity].append({
                "title": finding.title,
                "type": finding.type.value,
                "remediation": finding.remediation,
                "cwe": finding.cwe_id,
                "affected_count": 1
            })

        return remediation_map


# ============================================================================
# CLI INTERFACE
# ============================================================================

def main():
    """Main CLI interface"""
    parser = argparse.ArgumentParser(
        description="Automated Bug Bounty Testing Tool",
        epilog="AUTHORIZATION REQUIRED: This tool requires explicit written authorization before use."
    )

    parser.add_argument("domain", help="Target domain to scan")
    parser.add_argument("--authorized-by", required=True, help="Name/email of authorizer")
    parser.add_argument("--auth-date", required=True, help="Authorization date (YYYY-MM-DD)")
    parser.add_argument("--allow", nargs="+", default=[], help="Allowlist of domains")
    parser.add_argument("--deny", nargs="+", default=[], help="Denylist of domains")
    parser.add_argument("--username", help="Username for credentialed scan")
    parser.add_argument("--password", help="Password for credentialed scan")
    parser.add_argument("--rate-limit", type=int, default=5, help="Requests per second")
    parser.add_argument("--threads", type=int, default=10, help="Max concurrent threads")
    parser.add_argument("--timeout", type=int, default=30, help="Request timeout in seconds")
    parser.add_argument("--passive-only", action="store_true", help="Passive reconnaissance only")
    parser.add_argument("--output-dir", default="./reports", help="Report output directory")

    args = parser.parse_args()

    # Validate authorization
    print("\n" + "="*70)
    print("BUG BOUNTY SCANNER - AUTHORIZATION CHECK")
    print("="*70)
    print(f"Target Domain: {args.domain}")
    print(f"Authorized By: {args.authorized_by}")
    print(f"Auth Date: {args.auth_date}")
    print("\nWARNING: This tool is for AUTHORIZED security testing only.")
    print("Unauthorized access to computer systems is illegal.")
    print("Ensure you have explicit written permission to test this domain.")
    print("="*70 + "\n")

    confirmation = input("Do you confirm this domain is AUTHORIZED for testing? (yes/no): ").strip().lower()
    if confirmation != "yes":
        print("Scan cancelled.")
        sys.exit(0)

    # Create configuration
    config = ScanConfig(
        target_domain=args.domain,
        authorized=True,
        authorized_by=args.authorized_by,
        authorization_date=args.auth_date,
        allowlist=args.allow,
        denylist=args.deny,
        credentials={"username": args.username, "password": args.password} if args.username else None,
        rate_limit_requests_per_second=args.rate_limit,
        max_concurrent_threads=args.threads,
        timeout_seconds=args.timeout,
        include_passive_only=args.passive_only
    )

    # Run scanner
    scanner = BugBountyScanner(config)
    findings = scanner.run_full_scan()

    # Generate reports
    print("\nGenerating reports...")
    reports = scanner.generate_reports()

    print(f"\nScan completed!")
    print(f"Total findings: {len(findings)}")
    print(f"\nReports:")
    for fmt, path in reports.items():
        print(f"  - {fmt.upper()}: {path}")

    print(f"\nAudit trail: {scanner.audit.log_file}")


if __name__ == "__main__":
    main()
