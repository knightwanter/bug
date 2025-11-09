#!/usr/bin/env python3
"""
Verification script for Bug Bounty Scanner installation
Checks all dependencies and configuration before running tests
"""

import subprocess
import sys
import os
from pathlib import Path

class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    END = '\033[0m'

def print_header():
    print(f"\n{Colors.BLUE}")
    print("=" * 50)
    print("Bug Bounty Scanner - Installation Verification")
    print("=" * 50)
    print(f"{Colors.END}\n")

def check(name, result, error_msg=""):
    status = f"{Colors.GREEN}✓ PASS{Colors.END}" if result else f"{Colors.RED}✗ FAIL{Colors.END}"
    print(f"[{status}] {name}", end="")
    if error_msg and not result:
        print(f" - {Colors.YELLOW}{error_msg}{Colors.END}", end="")
    print()
    return result

def main():
    print_header()

    all_pass = True

    # Check Python version
    print(f"{Colors.BLUE}[*] Python Environment{Colors.END}")
    py_version = sys.version_info
    python_ok = py_version.major >= 3 and py_version.minor >= 8
    all_pass &= check("Python 3.8+", python_ok, f"Found Python {py_version.major}.{py_version.minor}")
    print(f"    Version: {sys.version.split()[0]}\n")

    # Check required packages
    print(f"{Colors.BLUE}[*] Python Packages{Colors.END}")
    required_packages = {
        'requests': 'HTTP requests library',
        'urllib3': 'URL handling',
        'validators': 'Input validation'
    }

    for package, description in required_packages.items():
        try:
            __import__(package)
            all_pass &= check(f"{package}", True)
        except ImportError:
            all_pass &= check(f"{package}", False, "Not installed")
    print()

    # Check system tools
    print(f"{Colors.BLUE}[*] System Tools{Colors.END}")
    system_tools = {
        'dig': 'DNS queries',
        'curl': 'HTTP requests',
        'python3': 'Python interpreter',
        'pip3': 'Package manager'
    }

    for tool, description in system_tools.items():
        try:
            result = subprocess.run(['which', tool], capture_output=True, timeout=5)
            tool_found = result.returncode == 0
            all_pass &= check(f"{tool}", tool_found)
        except Exception as e:
            all_pass &= check(f"{tool}", False, str(e))
    print()

    # Check optional tools
    print(f"{Colors.BLUE}[*] Optional Tools (Enhanced Scanning){Colors.END}")
    optional_tools = {
        'amass': 'Advanced subdomain enumeration',
        'subfinder': 'Subdomain discovery',
        'assetfinder': 'Asset discovery'
    }

    optional_pass = True
    for tool, description in optional_tools.items():
        try:
            result = subprocess.run(['which', tool], capture_output=True, timeout=5)
            tool_found = result.returncode == 0
            optional_pass &= check(f"{tool}", tool_found, "Optional - Install for enhanced scanning")
        except Exception as e:
            optional_pass &= check(f"{tool}", False, "Optional - Not critical")
    print()

    # Check directory structure
    print(f"{Colors.BLUE}[*] Directory Structure{Colors.END}")
    required_dirs = ['reports', 'scans', 'audit_logs']
    for directory in required_dirs:
        dir_path = Path(directory)
        exists = dir_path.exists()
        if exists:
            check(f"{directory}/", True)
        else:
            check(f"{directory}/", False, "Will be created on first run")
    print()

    # Check main script
    print(f"{Colors.BLUE}[*] Main Script{Colors.END}")
    script_exists = Path('bug_bounty_scanner.py').exists()
    all_pass &= check("bug_bounty_scanner.py", script_exists)

    if script_exists:
        script_executable = os.access('bug_bounty_scanner.py', os.X_OK)
        check("Script executable", script_executable, "Run: chmod +x bug_bounty_scanner.py")
    print()

    # Check documentation
    print(f"{Colors.BLUE}[*] Documentation{Colors.END}")
    docs = {
        'README.md': 'Complete documentation',
        'QUICKSTART.md': 'Quick reference guide',
        'ADVANCED.md': 'Advanced configuration',
        'AUTHORIZATION_TEMPLATE.md': 'Legal templates',
        'requirements.txt': 'Dependency list'
    }

    docs_found = 0
    for doc, description in docs.items():
        doc_exists = Path(doc).exists()
        check(doc, doc_exists)
        if doc_exists:
            docs_found += 1
    print()

    # Network connectivity test
    print(f"{Colors.BLUE}[*] Network Connectivity{Colors.END}")
    try:
        import socket
        socket.create_connection(("1.1.1.1", 53), timeout=5)
        check("Internet connectivity", True)
    except Exception as e:
        check("Internet connectivity", False, "May affect remote checks")
    print()

    # Summary
    print(f"{Colors.BLUE}[*] Summary{Colors.END}")
    if all_pass:
        print(f"{Colors.GREEN}✓ All critical checks passed!{Colors.END}")
        print(f"  Tool is ready to use.")
        print(f"\n  Quick start:")
        print(f"    python3 bug_bounty_scanner.py example.com \\")
        print(f"      --authorized-by 'Your Name' \\")
        print(f"      --auth-date '2024-01-15'\n")
        return 0
    else:
        print(f"{Colors.YELLOW}⚠ Some checks failed or missing dependencies{Colors.END}")
        print(f"  Install dependencies:")
        print(f"    pip install -r requirements.txt\n")

        if not optional_pass:
            print(f"  Optional tools not installed (scan still works, but less comprehensive)")
            print(f"  Install optional tools for full functionality:")
            print(f"    ./install.sh\n")

        return 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Verification cancelled by user{Colors.END}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Colors.RED}Verification error: {e}{Colors.END}")
        sys.exit(1)
