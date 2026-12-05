"""
KRISH-SOC — Security Operations Center Dashboard
Main Application Entry Point (Tkinter GUI)
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import sys
import os
from typing import Dict, Optional, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import APP_NAME, APP_VERSION, APP_DESCRIPTION, SEVERITY_LEVELS
from modules.log_monitor import LogMonitor
from modules.process_monitor import ProcessMonitor
from modules.network_monitor import NetworkMonitor
from modules.file_monitor import FileMonitor
from modules.threat_detector import ThreatDetector
from modules.alert_system import AlertSystem


class KRISHSOCDashboard:
    """Main SOC Dashboard window."""

    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_NAME} v{APP_VERSION}")
        self.root.geometry("1200x800")
        self.root.resizable(True, True)

        # Initialize components
        try:
            self.detector = ThreatDetector()
            self.alert_system = AlertSystem()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to initialize components: {e}")
            root.destroy()
            return

        # Initialize monitors
        try:
            self.log_monitor = LogMonitor(callback=self._on_log_event)
            self.process_monitor = ProcessMonitor(callback=self._on_process_event)
            self.network_monitor = NetworkMonitor(callback=self._on_network_event)
            self.file_monitor = FileMonitor(
                callback=self._on_file_event,
                paths=["C:\\Windows\\System32", os.path.expanduser("~\\Documents")]
            )
        except Exception as e:
            messagebox.showerror("Error", f"Failed to initialize monitors: {e}")
            root.destroy()
            return

        # Colors
        self.colors = {
            "bg": "#f0f4f8",
            "header": "#1a365d",
            "critical": "#e74c3c",
            "high": "#e67e22",
            "medium": "#f39c12",
            "low": "#2ecc71",
            "info": "#3498db",
            "text": "#2d3748"
        }

        self._setup_styles()
        self._create_widgets()
        self._start_monitoring()

        # Welcome message
        self.log(f"Welcome to {APP_NAME} v{APP_VERSION}")
        self.log("SOC Dashboard initialized")
        self.log("-" * 50)

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background=self.colors["bg"])
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"), foreground=self.colors["header"])
        style.configure("Stat.TLabel", font=("Segoe UI", 10), foreground=self.colors["text"])

    def _create_widgets(self):
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky="nsew")
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        main_frame.rowconfigure(2, weight=1)

        # Header
        header = ttk.Frame(main_frame)
        header.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        ttk.Label(header, text="🛡️ KRISH-SOC", style="Header.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(header, text=f"v{APP_VERSION} — Security Operations Center").grid(row=1, column=0, sticky="w")

        # Stats Cards
        stats_frame = ttk.Frame(main_frame)
        stats_frame.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 10))

        self.stat_labels = {}
        stats = [
            ("Total Events", "0", "info"),
            ("Total Alerts", "0", "danger"),
            ("Critical", "0", "critical"),
            ("High", "0", "high"),
            ("Medium", "0", "medium"),
            ("Low", "0", "low")
        ]

        for i, (label, value, color) in enumerate(stats):
            card = ttk.LabelFrame(stats_frame, text=label, padding="10")
            card.grid(row=0, column=i, padx=5, sticky="ew")
            self.stat_labels[label] = ttk.Label(card, text=value, font=("Segoe UI", 14, "bold"))
            self.stat_labels[label].pack()

        # Notebook (Tabs)
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(0, 10))

        # Dashboard Tab
        self.dashboard_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.dashboard_frame, text="📊 Dashboard")
        self._create_dashboard_tab()

        # Alerts Tab
        self.alerts_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.alerts_frame, text="🚨 Alerts")
        self._create_alerts_tab()

        # Process Tab
        self.process_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.process_frame, text="⚙️ Processes")
        self._create_process_tab()

        # Network Tab
        self.network_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.network_frame, text="🌐 Network")
        self._create_network_tab()

        # Log Panel
        log_frame = ttk.LabelFrame(main_frame, text="Activity Log", padding="5")
        log_frame.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        log_frame.columnconfigure(0, weight=1)

        self.log_text = scrolledtext.ScrolledText(log_frame, height=6, width=120, font=("Consolas", 9))
        self.log_text.grid(row=0, column=0, sticky="ew")

    def _create_dashboard_tab(self):
        frame = self.dashboard_frame
        frame.columnconfigure(0, weight=1)

        ttk.Label(frame, text="Real-Time Threat Detection", font=("Segoe UI", 12, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 10))

        self.threat_text = scrolledtext.ScrolledText(frame, height=15, width=100, font=("Consolas", 9))
        self.threat_text.grid(row=1, column=0, sticky="nsew")
        frame.rowconfigure(1, weight=1)

    def _create_alerts_tab(self):
        frame = self.alerts_frame
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        btn_frame = ttk.Frame(frame)
        btn_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Button(btn_frame, text="Refresh", command=self._refresh_alerts).pack(side="left", padx=(0, 5))
        ttk.Button(btn_frame, text="Clear All", command=self._clear_alerts).pack(side="left")

        self.alerts_text = scrolledtext.ScrolledText(frame, height=20, width=120, font=("Consolas", 9))
        self.alerts_text.grid(row=1, column=0, sticky="nsew")

    def _create_process_tab(self):
        frame = self.process_frame
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        self.process_text = scrolledtext.ScrolledText(frame, height=20, width=120, font=("Consolas", 9))
        self.process_text.grid(row=1, column=0, sticky="nsew")

    def _create_network_tab(self):
        frame = self.network_frame
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        self.network_text = scrolledtext.ScrolledText(frame, height=20, width=120, font=("Consolas", 9))
        self.network_text.grid(row=1, column=0, sticky="nsew")

    def _start_monitoring(self):
        """Start all monitors."""
        try:
            self.log_monitor.start()
            self.log("Log monitor started")
        except Exception as e:
            self.log(f"Log monitor failed: {e}")

        try:
            self.process_monitor.start()
            self.log("Process monitor started")
        except Exception as e:
            self.log(f"Process monitor failed: {e}")

        try:
            self.network_monitor.start()
            self.log("Network monitor started")
        except Exception as e:
            self.log(f"Network monitor failed: {e}")

        try:
            self.file_monitor.start()
            self.log("File monitor started")
        except Exception as e:
            self.log(f"File monitor failed: {e}")

        # Start UI update loop
        self._update_ui()

    def _update_ui(self):
        """Periodic UI update with error handling."""
        try:
            self._update_stats()
        except Exception as e:
            self.log(f"Stats update error: {e}")

        try:
            self._update_threats()
        except Exception as e:
            self.log(f"Threats update error: {e}")

        try:
            self._update_alerts()
        except Exception as e:
            self.log(f"Alerts update error: {e}")

        try:
            self._update_processes()
        except Exception as e:
            self.log(f"Processes update error: {e}")

        try:
            self._update_network()
        except Exception as e:
            self.log(f"Network update error: {e}")

        self.root.after(3000, self._update_ui)

    def _update_stats(self):
        """Update statistics cards."""
        summary = self.detector.get_threat_summary()
        total_events = sum(summary.values())
        total_alerts = len(self.alert_system.alerts)

        self.stat_labels["Total Events"].configure(text=str(total_events))
        self.stat_labels["Total Alerts"].configure(text=str(total_alerts))
        self.stat_labels["Critical"].configure(text=str(summary.get("Critical", 0)))
        self.stat_labels["High"].configure(text=str(summary.get("High", 0)))
        self.stat_labels["Medium"].configure(text=str(summary.get("Medium", 0)))
        self.stat_labels["Low"].configure(text=str(summary.get("Low", 0)))

    def _update_threats(self):
        """Update threat display."""
        alerts = self.detector.get_alerts(limit=20)
        self.threat_text.delete(1.0, tk.END)

        if not alerts:
            self.threat_text.insert(tk.END, "No threats detected\n")
            return

        for alert in reversed(alerts):
            severity = alert.get("severity", "Info")
            color = SEVERITY_LEVELS.get(severity, "#3498db")
            self.threat_text.insert(tk.END,
                f"[{alert['timestamp']}] [{severity}] {alert['description']}\n",
                severity)
            self.threat_text.tag_configure(severity, foreground=color)

    def _update_alerts(self):
        """Update alerts display."""
        alerts = self.alert_system.get_alerts(limit=50)
        self.alerts_text.delete(1.0, tk.END)

        if not alerts:
            self.alerts_text.insert(tk.END, "No alerts\n")
            return

        for alert in reversed(alerts):
            self.alerts_text.insert(tk.END,
                f"[{alert['alert_id']}] [{alert['severity']}] {alert['description']} "
                f"({alert['event_count']} events) - {alert['status']}\n")

    def _update_processes(self):
        """Update process display."""
        try:
            processes = self.process_monitor.get_all_processes()[:20]
        except Exception:
            processes = []

        self.process_text.delete(1.0, tk.END)
        self.process_text.insert(tk.END, f"{'PID':<8} {'Name':<30} {'User':<20} {'CPU%':<8} {'Mem%':<8}\n")
        self.process_text.insert(tk.END, "-" * 80 + "\n")

        for proc in processes:
            try:
                cpu = proc.get('cpu_percent') or 0
                mem = proc.get('memory_percent') or 0
                user = proc.get('username') or 'N/A'
                self.process_text.insert(tk.END,
                    f"{proc.get('pid', 'N/A'):<8} {proc.get('name', 'N/A'):<30} "
                    f"{user:<20} {cpu:<8.1f} {mem:<8.1f}\n")
            except Exception:
                continue

    def _update_network(self):
        """Update network display."""
        try:
            connections = self.network_monitor.get_all_connections()[:20]
        except Exception:
            connections = []

        self.network_text.delete(1.0, tk.END)
        self.network_text.insert(tk.END, f"{'Local':<30} {'Remote':<30} {'Status':<15} {'PID':<8}\n")
        self.network_text.insert(tk.END, "-" * 90 + "\n")

        for conn in connections:
            try:
                self.network_text.insert(tk.END,
                    f"{conn.get('local', 'N/A'):<30} {conn.get('remote', 'N/A'):<30} "
                    f"{conn.get('status', 'N/A'):<15} {conn.get('pid', 'N/A'):<8}\n")
            except Exception:
                continue

    def _refresh_alerts(self):
        try:
            self._update_alerts()
            self.log("Alerts refreshed")
        except Exception as e:
            self.log(f"Refresh error: {e}")

    def _clear_alerts(self):
        if messagebox.askyesno("Confirm", "Clear all alerts?"):
            self.alert_system.alerts.clear()
            self._update_alerts()
            self.log("Alerts cleared")

    def log(self, message: str):
        self.log_text.insert(tk.END, f"{message}\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()

    # Event callbacks
    def _on_log_event(self, event: Dict):
        try:
            threat = self.detector.analyze_event(event)
            if threat:
                self.alert_system.create_alert(threat)
                self.log(f"🚨 THREAT: {threat['description']} ({threat['severity']})")
            else:
                self.log(f"[LOG] {event['source']} - ID:{event['event_id']}")
        except Exception as e:
            self.log(f"Log event error: {e}")

    def _on_process_event(self, proc: Dict):
        try:
            if proc.get("suspicious"):
                self.log(f"⚠ SUSPICIOUS PROCESS: {proc['name']} (PID:{proc['pid']}) - {proc.get('reason', '')}")
            else:
                self.log(f"[PROCESS] {proc['name']} (PID:{proc['pid']})")
        except Exception as e:
            self.log(f"Process event error: {e}")

    def _on_network_event(self, conn: Dict):
        try:
            if conn.get("suspicious"):
                self.log(f"🌐 SUSPICIOUS CONNECTION: {conn['local_address']} -> {conn['remote_address']}")
            else:
                self.log(f"[NETWORK] {conn['local_address']} -> {conn['remote_address']}")
        except Exception as e:
            self.log(f"Network event error: {e}")

    def _on_file_event(self, event: Dict):
        try:
            if event.get("suspicious"):
                self.log(f"📁 SUSPICIOUS FILE: {event['action']} - {event['path']}")
            else:
                self.log(f"[FILE] {event['action']} - {event['path']}")
        except Exception as e:
            self.log(f"File event error: {e}")


def is_admin():
    """Check if running as Administrator on Windows."""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def main():
    # Check for administrator privileges
    if not is_admin():
        messagebox.showwarning(
            "Administrator Privileges Required",
            "KRISH-SOC needs Administrator privileges to access Windows Event Logs.\n\n"
            "Please right-click Command Prompt and select 'Run as Administrator',\n"
            "then run: python main.py\n\n"
            "The app will start but log monitoring may not work without admin rights."
        )
    
    root = tk.Tk()
    app = KRISHSOCDashboard(root)
    root.mainloop()


if __name__ == "__main__":
    main()