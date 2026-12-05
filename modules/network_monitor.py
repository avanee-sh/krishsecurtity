"""
Network Monitor for KRISH-SOC
Monitors network connections and detects suspicious network activity.
"""

import psutil
from typing import List, Dict, Optional
import threading
import time


class NetworkMonitor:
    """Monitors network connections on the system."""

    def __init__(self, callback=None):
        self.callback = callback
        self.running = False
        self.thread = None
        self.known_connections = set()

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)

    def _monitor_loop(self):
        self.known_connections = self._get_connections()

        while self.running:
            current_connections = self._get_connections()
            new_connections = current_connections - self.known_connections

            for conn in new_connections:
                conn_info = {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "local_address": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                    "remote_address": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A",
                    "status": conn.status,
                    "family": str(conn.family),
                    "type": str(conn.type),
                    "pid": conn.pid
                }

                suspicious = self._is_suspicious(conn_info)
                if suspicious:
                    conn_info["suspicious"] = True
                    conn_info["reason"] = suspicious

                if self.callback:
                    self.callback(conn_info)

                self.known_connections.add(conn)

            self.known_connections = self.known_connections & current_connections

            time.sleep(3)

    def _get_connections(self) -> set:
        """Get set of current network connections."""
        connections = set()
        try:
            for conn in psutil.net_connections():
                conn_tuple = (
                    conn.laddr.ip if conn.laddr else "",
                    conn.laddr.port if conn.laddr else 0,
                    conn.raddr.ip if conn.raddr else "",
                    conn.raddr.port if conn.raddr else 0,
                    conn.status,
                    conn.pid
                )
                connections.add(conn_tuple)
        except Exception:
            pass
        return connections

    def _is_suspicious(self, conn_info: Dict) -> Optional[str]:
        """Check if a connection is suspicious."""
        suspicious_ports = [4444, 5555, 6666, 7777, 8080, 12345, 31337]
        remote = conn_info.get("remote_address", "")

        for port in suspicious_ports:
            if f":{port}" in remote:
                return f"Connection to suspicious port: {port}"

        return None

    def get_all_connections(self) -> List[Dict]:
        """Get list of all active network connections."""
        connections = []
        try:
            for conn in psutil.net_connections():
                connections.append({
                    "local": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                    "remote": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A",
                    "status": conn.status,
                    "pid": conn.pid
                })
        except Exception:
            pass
        return connections


if __name__ == "__main__":
    def on_connection(conn):
        status = "⚠ SUSPICIOUS" if conn.get("suspicious") else "✓ Normal"
        print(f"[{conn['timestamp']}] {status} - {conn['local_address']} -> {conn['remote_address']} - {conn.get('reason', '')}")

    monitor = NetworkMonitor(callback=on_connection)
    monitor.start()
    print("Monitoring network connections... Press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        monitor.stop()