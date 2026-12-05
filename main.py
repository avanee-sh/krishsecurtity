"""
KRISH-SECURITY — Multi-Function Security Toolkit
Main Application Entry Point (Tkinter GUI)
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import APP_NAME, APP_VERSION, APP_DESCRIPTION
from modules.password_analyzer import analyze_password, get_strength_color
from modules.file_encryptor import FileEncryptor
from modules.port_scanner import PortScanner
from modules.secure_delete import SecureDeleter
from modules.vuln_checker import VulnerabilityChecker


class KRISHSECURITYApp:
    """Main application window."""

    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("900x700")
        self.root.resizable(True, True)

        # Set theme colors
        self.colors = {
            "bg": "#f0f4f8",
            "header": "#1a365d",
            "primary": "#2c5282",
            "success": "#2ecc71",
            "warning": "#f39c12",
            "danger": "#e74c3c",
            "text": "#2d3748",
            "light": "#e2e8f0"
        }

        self._setup_styles()
        self._create_widgets()

        # Show welcome message
        self.log(f"Welcome to {APP_NAME} v{APP_VERSION}")
        self.log("MCA Cyber Security Mini Project")
        self.log("-" * 50)

    def _setup_styles(self):
        """Configure TTK styles."""
        style = ttk.Style()
        style.theme_use("clam")

        style.configure("TNotebook", background=self.colors["bg"])
        style.configure("TNotebook.Tab", padding=[15, 5], font=("Segoe UI", 10, "bold"))
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"), foreground=self.colors["header"])
        style.configure("SubHeader.TLabel", font=("Segoe UI", 11), foreground=self.colors["text"])
        style.configure("Result.TLabel", font=("Consolas", 10), foreground=self.colors["text"])
        style.configure("Danger.TButton", foreground="white")

    def _create_widgets(self):
        """Create all UI widgets."""
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        main_frame.rowconfigure(2, weight=1)

        # Header
        header_frame = ttk.Frame(main_frame)
        header_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))

        ttk.Label(header_frame, text="🛡️ KRISH-SECURITY", style="Header.TLabel").grid(row=0, column=0, sticky=tk.W)
        ttk.Label(header_frame, text=f"v{APP_VERSION} — Multi-Function Security Toolkit", style="SubHeader.TLabel").grid(row=1, column=0, sticky=tk.W)
        ttk.Separator(header_frame, orient="horizontal").grid(row=2, column=0, sticky=(tk.W, tk.E), pady=(5, 0))

        # Notebook (tabs)
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))

        # Create tabs
        self._create_password_tab()
        self._create_encryption_tab()
        self._create_port_scanner_tab()
        self._create_secure_delete_tab()
        self._create_vulnerability_tab()

        # Log panel at bottom
        self._create_log_panel(main_frame)

    def _create_log_panel(self, parent):
        """Create the log output panel."""
        log_frame = ttk.LabelFrame(parent, text="Activity Log", padding="5")
        log_frame.grid(row=3, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(10, 0))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)

        self.log_text = scrolledtext.ScrolledText(log_frame, height=8, width=100, font=("Consolas", 9))
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

    def log(self, message: str):
        """Add a message to the activity log."""
        self.log_text.insert(tk.END, f"{message}\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()

    def clear_log(self):
        """Clear the activity log."""
        self.log_text.delete(1.0, tk.END)

    # ========================================================================
    # Password Analyzer Tab
    # ========================================================================
    def _create_password_tab(self):
        frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(frame, text="🔐 Password Analyzer")

        frame.columnconfigure(1, weight=1)

        # Input
        ttk.Label(frame, text="Enter Password:").grid(row=0, column=0, sticky=tk.W, pady=(0, 5))
        self.pass_entry = ttk.Entry(frame, show="*", width=40)
        self.pass_entry.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        self.pass_entry.bind("<KeyRelease>", lambda e: self._analyze_on_type())

        # Show/hide checkbox
        self.show_pass = tk.BooleanVar()
        ttk.Checkbutton(frame, text="Show password", variable=self.show_pass,
                       command=self._toggle_password_visibility).grid(row=2, column=0, sticky=tk.W, pady=(0, 15))

        # Results
        self.pass_score_label = ttk.Label(frame, text="Strength Score: --", font=("Segoe UI", 12, "bold"))
        self.pass_score_label.grid(row=3, column=0, sticky=tk.W, pady=(0, 5))

        self.pass_strength_label = ttk.Label(frame, text="Strength: --", font=("Segoe UI", 11))
        self.pass_strength_label.grid(row=4, column=0, sticky=tk.W, pady=(0, 5))

        self.pass_entropy_label = ttk.Label(frame, text="Entropy: -- bits", font=("Consolas", 10))
        self.pass_entropy_label.grid(row=5, column=0, sticky=tk.W, pady=(0, 5))

        self.pass_details_text = scrolledtext.ScrolledText(frame, height=8, width=60, font=("Consolas", 9))
        self.pass_details_text.grid(row=6, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))

    def _toggle_password_visibility(self):
        self.pass_entry.configure(show="" if self.show_pass.get() else "*")

    def _analyze_on_type(self):
        password = self.pass_entry.get()
        if password:
            self._analyze_password(password)

    def _analyze_password(self, password: str = None):
        if password is None:
            password = self.pass_entry.get()

        if not password:
            self.pass_score_label.configure(text="Strength Score: --")
            self.pass_strength_label.configure(text="Strength: --")
            self.pass_entropy_label.configure(text="Entropy: -- bits")
            self.pass_details_text.delete(1.0, tk.END)
            return

        result = analyze_password(password)

        # Update score with color
        score = result["score"]
        color = get_strength_color(score)
        self.pass_score_label.configure(text=f"Strength Score: {score}/100", foreground=color)
        self.pass_strength_label.configure(text=f"Strength: {result['strength']}", foreground=color)
        self.pass_entropy_label.configure(text=f"Entropy: {result['entropy']} bits")

        # Build details
        details = []
        details.append(f"Length: {result['length']} characters")
        details.append(f"Uppercase: {'Yes' if result['has_upper'] else 'No'}")
        details.append(f"Lowercase: {'Yes' if result['has_lower'] else 'No'}")
        details.append(f"Digits: {'Yes' if result['has_digit'] else 'No'}")
        details.append(f"Special chars: {'Yes' if result['has_special'] else 'No'}")
        details.append(f"Common password: {'Yes' if result['is_common'] else 'No'}")
        details.append("")
        details.append("Detected Patterns:")
        if result['patterns']:
            for p in result['patterns']:
                details.append(f"  ⚠ {p}")
        else:
            details.append("  None detected")
        details.append("")
        details.append("Suggestions:")
        for s in result['suggestions']:
            details.append(f"  • {s}")

        self.pass_details_text.delete(1.0, tk.END)
        self.pass_details_text.insert(tk.END, "\n".join(details))

    # ========================================================================
    # File Encryption Tab
    # ========================================================================
    def _create_encryption_tab(self):
        frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(frame, text="🔒 File Encryptor")

        frame.columnconfigure(1, weight=1)

        # File selection
        ttk.Label(frame, text="Select File:").grid(row=0, column=0, sticky=tk.W, pady=(0, 5))
        self.enc_file_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.enc_file_var, width=50).grid(row=1, column=0, sticky=(tk.W, tk.E), padx=(0, 5))
        ttk.Button(frame, text="Browse", command=self._browse_encrypt_file).grid(row=1, column=1, sticky=tk.E)

        # Password
        ttk.Label(frame, text="Encryption Password:").grid(row=2, column=0, sticky=tk.W, pady=(15, 5))
        self.enc_pass_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.enc_pass_var, show="*", width=40).grid(row=3, column=0, sticky=(tk.W, tk.E), pady=(0, 10))

        # Buttons
        btn_frame = ttk.Frame(frame)
        btn_frame.grid(row=4, column=0, columnspan=2, pady=(0, 15))

        ttk.Button(btn_frame, text="Encrypt File", command=self._encrypt_file).pack(side=tk.LEFT, padx=(0, 5))
        ttk.Button(btn_frame, text="Decrypt File", command=self._decrypt_file).pack(side=tk.LEFT)

        # Result
        self.enc_result_label = ttk.Label(frame, text="", font=("Segoe UI", 10))
        self.enc_result_label.grid(row=5, column=0, columnspan=2, sticky=tk.W)

    def _browse_encrypt_file(self):
        filename = filedialog.askopenfilename(title="Select file to encrypt/decrypt")
        if filename:
            self.enc_file_var.set(filename)

    def _encrypt_file(self):
        file_path = self.enc_file_var.get()
        password = self.enc_pass_var.get()

        if not file_path:
            messagebox.showerror("Error", "Please select a file")
            return
        if not password:
            messagebox.showerror("Error", "Please enter a password")
            return

        encryptor = FileEncryptor()
        success, message = encryptor.encrypt_file(file_path, password)

        if success:
            self.enc_result_label.configure(text=message, foreground=self.colors["success"])
            self.log(f"[ENCRYPT] {message}")
        else:
            self.enc_result_label.configure(text=message, foreground=self.colors["danger"])
            self.log(f"[ENCRYPT ERROR] {message}")

    # ========================================================================
    # Decrypt File
    # ========================================================================

    def _decrypt_file(self):
        file_path = self.enc_file_var.get()
        password = self.enc_pass_var.get()

        if not file_path:
            messagebox.showerror("Error", "Please select a file")
            return
        if not password:
            messagebox.showerror("Error", "Please enter a password")
            return

        encryptor = FileEncryptor()
        success, message, output_path = encryptor.decrypt_file(file_path, password)

        if success:
            self.enc_result_label.configure(text=message, foreground=self.colors["success"])
            self.log(f"[DECRYPT] {message}")
        else:
            self.enc_result_label.configure(text=message, foreground=self.colors["danger"])
            self.log(f"[DECRYPT ERROR] {message}")

    # ========================================================================
    # Port Scanner Tab
    # ========================================================================

    # ========================================================================
    # Port Scanner Tab
    # ========================================================================
    def _create_port_scanner_tab(self):
        frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(frame, text="🌐 Port Scanner")

        frame.columnconfigure(1, weight=1)

        # Target host
        ttk.Label(frame, text="Target Host:").grid(row=0, column=0, sticky=tk.W, pady=(0, 5))
        self.scan_host_var = tk.StringVar(value="localhost")
        ttk.Entry(frame, textvariable=self.scan_host_var, width=40).grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(0, 10))

        # Scan options
        options_frame = ttk.LabelFrame(frame, text="Scan Options", padding="10")
        options_frame.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))

        self.scan_type = tk.StringVar(value="common")
        ttk.Radiobutton(options_frame, text="Common Ports", variable=self.scan_type, value="common").grid(row=0, column=0, sticky=tk.W)
        ttk.Radiobutton(options_frame, text="Custom Range", variable=self.scan_type, value="range").grid(row=0, column=1, sticky=tk.W)

        range_frame = ttk.Frame(options_frame)
        range_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(5, 0))
        ttk.Label(range_frame, text="Start:").pack(side=tk.LEFT)
        self.scan_start_var = tk.StringVar(value="1")
        ttk.Entry(range_frame, textvariable=self.scan_start_var, width=8).pack(side=tk.LEFT, padx=(5, 10))
        ttk.Label(range_frame, text="End:").pack(side=tk.LEFT)
        self.scan_end_var = tk.StringVar(value="1000")
        ttk.Entry(range_frame, textvariable=self.scan_end_var, width=8).pack(side=tk.LEFT, padx=(5, 0))

        # Scan button
        ttk.Button(frame, text="Start Scan", command=self._start_port_scan).grid(row=3, column=0, columnspan=2, pady=(0, 10))

        # Results
        self.scan_results_text = scrolledtext.ScrolledText(frame, height=15, width=80, font=("Consolas", 9))
        self.scan_results_text.grid(row=4, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S))
        frame.rowconfigure(4, weight=1)

    def _start_port_scan(self):
        host = self.scan_host_var.get().strip()
        if not host:
            messagebox.showerror("Error", "Please enter a target host")
            return

        self.log(f"[SCAN] Starting port scan on {host}...")
        self.scan_results_text.delete(1.0, tk.END)

        scanner = PortScanner(timeout=0.5, max_threads=100)

        try:
            if self.scan_type.get() == "common":
                results = scanner.scan_common_ports(host)
            else:
                start = int(self.scan_start_var.get())
                end = int(self.scan_end_var.get())
                results = scanner.scan_port_range(host, start, end)

            open_ports = [r for r in results if r["status"] == "open"]

            self.scan_results_text.insert(tk.END, f"Scan Results for {host}\n")
            self.scan_results_text.insert(tk.END, f"Ports scanned: {len(results)}\n")
            self.scan_results_text.insert(tk.END, f"Open ports: {len(open_ports)}\n")
            self.scan_results_text.insert(tk.END, "-" * 60 + "\n")
            self.scan_results_text.insert(tk.END, f"{'Port':<8} {'Status':<10} {'Service':<15} {'Time(ms)'}\n")
            self.scan_results_text.insert(tk.END, "-" * 60 + "\n")

            for r in results:
                status_color = "OPEN" if r["status"] == "open" else "closed"
                time_str = str(r.get("response_time", "N/A"))
                self.scan_results_text.insert(tk.END,
                    f"{r['port']:<8} {status_color:<10} {r['service']:<15} {time_str}\n")

            self.scan_results_text.insert(tk.END, "-" * 60 + "\n")
            self.log(f"[SCAN] Completed. {len(open_ports)} open ports found.")

        except ValueError:
            messagebox.showerror("Error", "Invalid port range")
        except Exception as e:
            messagebox.showerror("Error", f"Scan failed: {str(e)}")
            self.log(f"[SCAN ERROR] {str(e)}")

    # ========================================================================
    # Secure Delete Tab
    # ========================================================================
    def _create_secure_delete_tab(self):
        frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(frame, text="🗑️ Secure Delete")

        frame.columnconfigure(1, weight=1)

        # File selection
        ttk.Label(frame, text="Select File/Folder:").grid(row=0, column=0, sticky=tk.W, pady=(0, 5))
        self.del_path_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self.del_path_var, width=50).grid(row=1, column=0, sticky=(tk.W, tk.E), padx=(0, 5))
        ttk.Button(frame, text="Browse", command=self._browse_delete_path).grid(row=1, column=1, sticky=tk.E)

        # Delete button
        ttk.Button(frame, text="Secure Delete", command=self._secure_delete_file).grid(row=2, column=0, columnspan=2, pady=(15, 10))

        # Warning
        warning_label = ttk.Label(frame, text="⚠ WARNING: Secure deletion is irreversible!",
                                 foreground=self.colors["danger"], font=("Segoe UI", 9, "bold"))
        warning_label.grid(row=3, column=0, columnspan=2, pady=(0, 10))

        # Result
        self.del_result_label = ttk.Label(frame, text="", font=("Segoe UI", 10))
        self.del_result_label.grid(row=4, column=0, columnspan=2, sticky=tk.W)

    def _browse_delete_path(self):
        path = filedialog.askopenfilename(title="Select file to securely delete")
        if not path:
            path = filedialog.askdirectory(title="Select folder to securely delete")
        if path:
            self.del_path_var.set(path)

    def _secure_delete_file(self):
        path = self.del_path_var.get()
        if not path:
            messagebox.showerror("Error", "Please select a file or folder")
            return

        if not messagebox.askyesno("Confirm Secure Delete",
                                   f"Are you sure you want to securely delete:\n{path}\n\nThis action is IRREVERSIBLE!"):
            return

        deleter = SecureDeleter(passes=3)

        if os.path.isdir(path):
            success, message = deleter.delete_folder(path)
        else:
            success, message = deleter.delete_file(path)

        if success:
            self.del_result_label.configure(text=message, foreground=self.colors["success"])
            self.log(f"[DELETE] {message}")
        else:
            self.del_result_label.configure(text=message, foreground=self.colors["danger"])
            self.log(f"[DELETE ERROR] {message}")

    # ========================================================================
    # Vulnerability Checker Tab
    # ========================================================================
    def _create_vulnerability_tab(self):
        frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(frame, text="🔍 Vulnerability Checker")

        frame.columnconfigure(0, weight=1)

        # Scan button
        ttk.Button(frame, text="Run Security Scan", command=self._run_vuln_scan).grid(row=0, column=0, pady=(0, 10))

        # Results
        self.vuln_results_text = scrolledtext.ScrolledText(frame, height=20, width=100, font=("Consolas", 9))
        self.vuln_results_text.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        frame.rowconfigure(1, weight=1)

    def _run_vuln_scan(self):
        self.log("[VULN] Starting system vulnerability scan...")
        self.vuln_results_text.delete(1.0, tk.END)

        checker = VulnerabilityChecker()
        findings = checker.check_all()
        risk_level = checker.get_risk_level()

        # Display results
        self.vuln_results_text.insert(tk.END, "=" * 70 + "\n")
        self.vuln_results_text.insert(tk.END, "SYSTEM VULNERABILITY ASSESSMENT REPORT\n")
        self.vuln_results_text.insert(tk.END, "=" * 70 + "\n\n")
        self.vuln_results_text.insert(tk.END, f"Overall Risk Level: {risk_level}\n")
        self.vuln_results_text.insert(tk.END, f"Total Findings: {len(findings)}\n\n")
        self.vuln_results_text.insert(tk.END, "-" * 70 + "\n")

        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        findings.sort(key=lambda x: severity_order.get(x.get("severity", "Info"), 5))

        for i, finding in enumerate(findings, 1):
            self.vuln_results_text.insert(tk.END, f"\n[{i}] {finding['id']} — {finding['title']}\n")
            self.vuln_results_text.insert(tk.END, f"    Severity: {finding['severity']}\n")
            self.vuln_results_text.insert(tk.END, f"    Description: {finding['description']}\n")
            self.vuln_results_text.insert(tk.END, f"    Recommendation: {finding['recommendation']}\n")
            self.vuln_results_text.insert(tk.END, "-" * 70 + "\n")

        self.log(f"[VULN] Scan complete. Risk level: {risk_level} ({len(findings)} findings)")


def main():
    root = tk.Tk()
    app = KRISHSECURITYApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()