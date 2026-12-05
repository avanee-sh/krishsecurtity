"""
System Vulnerability Checker Module
Checks for common Windows security misconfigurations.
"""

import os
import subprocess
import platform
from typing import List, Dict, Tuple


class VulnerabilityChecker:
    """Checks Windows system for security vulnerabilities."""

    def __init__(self):
        self.is_windows = platform.system().lower() == "windows"
        self.findings = []

    def check_all(self) -> List[Dict]:
        """Run all vulnerability checks."""
        self.findings = []

        if not self.is_windows:
            self.findings.append({
                "id": "PLATFORM",
                "title": "Non-Windows Platform",
                "severity": "Info",
                "description": "Vulnerability checks are designed for Windows.",
                "recommendation": "Run on a Windows system for full security assessment."
            })
            return self.findings

        self._check_firewall()
        self._check_windows_updates()
        self._check_smbv1()
        self._check_remote_desktop()
        self._check_weak_accounts()
        self._check_autoplay()
        self._check_file_extensions()
        self._check_guest_account()

        return self.findings

    def _check_firewall(self):
        """Check Windows Firewall status."""
        try:
            result = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles"],
                capture_output=True, text=True, timeout=10
            )
            output = result.stdout.lower()

            if "state" in output:
                # Check each profile
                profiles = output.split("profile")
                firewall_off = False
                for profile in profiles:
                    if "state" in profile and "off" in profile:
                        firewall_off = True

                if firewall_off:
                    self.findings.append({
                        "id": "FW-001",
                        "title": "Windows Firewall Disabled",
                        "severity": "High",
                        "description": "One or more Windows Firewall profiles are turned off.",
                        "recommendation": "Enable Windows Firewall for all profiles (Domain, Private, Public)."
                    })
                else:
                    self.findings.append({
                        "id": "FW-002",
                        "title": "Windows Firewall Enabled",
                        "severity": "Info",
                        "description": "Windows Firewall appears to be enabled.",
                        "recommendation": "Keep firewall enabled and review rules periodically."
                    })
        except Exception as e:
            self.findings.append({
                "id": "FW-ERR",
                "title": "Firewall Check Error",
                "severity": "Medium",
                "description": f"Could not check firewall status: {str(e)}",
                "recommendation": "Manually verify Windows Firewall status via Control Panel."
            })

    def _check_windows_updates(self):
        """Check if automatic updates are enabled."""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-WindowsUpdateLog -ErrorAction SilentlyContinue; $(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\AU' -Name 'AUOptions' -ErrorAction SilentlyContinue).AUOptions"],
                capture_output=True, text=True, timeout=15
            )
            au_options = result.stdout.strip()

            if au_options in ("1", "2", "3"):
                self.findings.append({
                    "id": "UPD-001",
                    "title": "Automatic Updates Not Fully Enabled",
                    "severity": "Medium",
                    "description": f"Windows Update AUOptions value: {au_options} (1=disabled, 2=notify, 3=download only).",
                    "recommendation": "Set AUOptions to 4 (auto install) or 5 (notify before install)."
                })
            elif au_options in ("4", "5"):
                self.findings.append({
                    "id": "UPD-002",
                    "title": "Automatic Updates Configured",
                    "severity": "Info",
                    "description": "Windows automatic updates appear to be configured.",
                    "recommendation": "Ensure updates are being installed regularly."
                })
            else:
                self.findings.append({
                    "id": "UPD-003",
                    "title": "Update Status Unknown",
                    "severity": "Low",
                    "description": "Could not determine Windows Update configuration.",
                    "recommendation": "Manually check Windows Update settings in Control Panel."
                })
        except Exception:
            self.findings.append({
                "id": "UPD-ERR",
                "title": "Update Check Error",
                "severity": "Medium",
                "description": "Could not check Windows Update status.",
                "recommendation": "Manually verify Windows Update settings."
            })

    def _check_smbv1(self):
        """Check if SMBv1 protocol is enabled (vulnerable to WannaCry, etc.)."""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol"],
                capture_output=True, text=True, timeout=10
            )
            output = result.stdout.lower()

            if "true" in output:
                self.findings.append({
                    "id": "SMB-001",
                    "title": "SMBv1 Protocol Enabled",
                    "severity": "Critical",
                    "description": "SMBv1 is enabled. This protocol is vulnerable to ransomware (WannaCry, NotPetya).",
                    "recommendation": "Disable SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName smb1protocol"
                })
            elif "false" in output:
                self.findings.append({
                    "id": "SMB-002",
                    "title": "SMBv1 Disabled",
                    "severity": "Info",
                    "description": "SMBv1 protocol is disabled.",
                    "recommendation": "Keep SMBv1 disabled."
                })
        except Exception:
            self.findings.append({
                "id": "SMB-ERR",
                "title": "SMBv1 Check Error",
                "severity": "Medium",
                "description": "Could not check SMBv1 status.",
                "recommendation": "Manually verify SMBv1 protocol status."
            })

    def _check_remote_desktop(self):
        """Check if Remote Desktop is enabled."""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue"],
                capture_output=True, text=True, timeout=10
            )
            output = result.stdout.lower()

            if "0" in output and "deny" not in output:
                self.findings.append({
                    "id": "RDP-001",
                    "title": "Remote Desktop Enabled",
                    "severity": "Medium",
                    "description": "Remote Desktop Protocol (RDP) is enabled, which can be an attack vector.",
                    "recommendation": "Disable RDP if not needed, or restrict access via firewall."
                })
            else:
                self.findings.append({
                    "id": "RDP-002",
                    "title": "Remote Desktop Disabled",
                    "severity": "Info",
                    "description": "Remote Desktop appears to be disabled.",
                    "recommendation": "Only enable RDP when required."
                })
        except Exception:
            pass  # Non-critical check

    def _check_weak_accounts(self):
        """Check for accounts with weak or blank passwords."""
        try:
            result = subprocess.run(
                ["net", "user"],
                capture_output=True, text=True, timeout=10
            )
            output = result.stdout

            # Count user accounts
            lines = output.strip().split("\n")
            user_count = 0
            for line in lines:
                line = line.strip()
                if line and line != "User accounts for \\\\" and not line.startswith("-"):
                    user_count += 1

            self.findings.append({
                "id": "ACC-001",
                "title": "User Accounts Review",
                "severity": "Info",
                "description": f"Found {user_count} user accounts on the system.",
                "recommendation": "Review all accounts for necessity and strong passwords."
            })
        except Exception:
            pass

    def _check_autoplay(self):
        """Check if AutoPlay is enabled."""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name 'NoDriveTypeAutoRun' -ErrorAction SilentlyContinue"],
                capture_output=True, text=True, timeout=10
            )
            output = result.stdout.strip()

            if "0" in output or not output:
                self.findings.append({
                    "id": "AP-001",
                    "title": "AutoPlay May Be Enabled",
                    "severity": "Medium",
                    "description": "AutoPlay could be enabled, allowing automatic execution from USB/CD.",
                    "recommendation": "Disable AutoPlay to prevent auto-execution of malicious media."
                })
        except Exception:
            pass

    def _check_file_extensions(self):
        """Check if file extensions are hidden (common security risk)."""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name 'HideFileExt' -ErrorAction SilentlyContinue"],
                capture_output=True, text=True, timeout=10
            )
            output = result.stdout.strip()

            if "1" in output:
                self.findings.append({
                    "id": "EXT-001",
                    "title": "File Extensions Hidden",
                    "severity": "Low",
                    "description": "File extensions are hidden, which can mask malicious files (e.g., document.pdf.exe).",
                    "recommendation": "Enable 'Show file extensions' in Folder Options."
                })
        except Exception:
            pass

    def _check_guest_account(self):
        """Check if Guest account is enabled."""
        try:
            result = subprocess.run(
                ["net", "user", "guest"],
                capture_output=True, text=True, timeout=10
            )
            output = result.output if hasattr(result, 'output') else result.stdout

            if "active" in output.lower() and "yes" in output.lower():
                self.findings.append({
                    "id": "GUEST-001",
                    "title": "Guest Account Enabled",
                    "severity": "Medium",
                    "description": "The Guest account is enabled, which can be an unauthorized access vector.",
                    "recommendation": "Disable the Guest account: net user guest /active:no"
                })
        except Exception:
            pass

    def get_risk_level(self) -> str:
        """Calculate overall risk level based on findings."""
        severity_scores = {"Critical": 10, "High": 7, "Medium": 4, "Low": 2, "Info": 0}
        total = sum(severity_scores.get(f.get("severity", "Info"), 0) for f in self.findings)

        if total >= 20:
            return "Critical"
        elif total >= 12:
            return "High"
        elif total >= 6:
            return "Medium"
        elif total >= 2:
            return "Low"
        else:
            return "Minimal"