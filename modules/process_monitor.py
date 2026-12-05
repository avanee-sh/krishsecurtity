"""
Process Monitor for KRISH-SOC
Monitors running processes and detects suspicious process activity.
"""

import psutil
from typing import List, Dict
import threading
import time


class ProcessMonitor:
    """Monitors running processes on the system."""

    def __init__(self, callback=None):
        self.callback = callback
        self.running = False
        self.thread = None
        self.known_processes = set()

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)

    def _monitor_loop(self):
        self.known_processes = self._get_process_ids()

        while self.running:
            current_processes = self._get_process_ids()
            new_processes = current_processes - self.known_processes

            for pid in new_processes:
                try:
                    proc = psutil.Process(pid)
                    proc_info = {
                        "pid": pid,
                        "name": proc.name(),
                        "exe": proc.exe() if proc.exe() else "",
                        "cmdline": " ".join(proc.cmdline()),
                        "username": proc.username(),
                        "create_time": proc.create_time(),
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                    }

                    suspicious = self._is_suspicious(proc_info)
                    if suspicious:
                        proc_info["suspicious"] = True
                        proc_info["reason"] = suspicious

                    if self.callback:
                        self.callback(proc_info)

                    self.known_processes.add(pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            self.known_processes = self.known_processes & current_processes

            time.sleep(3)

    def _get_process_ids(self) -> set:
        """Get set of current process IDs."""
        return set(psutil.pids())

    def _is_suspicious(self, proc_info: Dict) -> Optional[str]:
        """Check if a process is suspicious."""
        suspicious_names = [
            "mimikatz", "powershell.exe", "cmd.exe", "cscript.exe",
            "wscript.exe", "regsvr32.exe", "rundll32.exe", "mshta.exe"
        ]

        proc_name = proc_info["name"].lower()
        cmdline = proc_info["cmdline"].lower()

        for name in suspicious_names:
            if name in proc_name:
                return f"Suspicious process name: {proc_info['name']}"

        suspicious_patterns = [
            "base64", "invoke-webrequest", "downloadstring",
            "iex ", "executionpolicy bypass", "hidden"
        ]

        for pattern in suspicious_patterns:
            if pattern in cmdline:
                return f"Suspicious command line pattern: {pattern}"

        return None

    def get_all_processes(self) -> List[Dict]:
        """Get list of all running processes."""
        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent']):
            try:
                processes.append(proc.info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return processes


from typing import Optional


if __name__ == "__main__":
    def on_process(proc):
        status = "⚠ SUSPICIOUS" if proc.get("suspicious") else "✓ Normal"
        print(f"[{proc['timestamp']}] {status} - PID:{proc['pid']} {proc['name']} - {proc.get('reason', '')}")

    monitor = ProcessMonitor(callback=on_process)
    monitor.start()
    print("Monitoring processes... Press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        monitor.stop()