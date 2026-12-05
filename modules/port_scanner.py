"""
Network Port Scanner Module
TCP port scanner for localhost and remote hosts.
"""

import socket
import threading
from typing import List, Dict, Tuple, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import time


class PortScanner:
    """TCP port scanner with multi-threading support."""

    def __init__(self, timeout: float = 1.0, max_threads: int = 100):
        self.timeout = timeout
        self.max_threads = max_threads

    def scan_single_port(self, host: str, port: int) -> Dict:
        """Scan a single port on a host."""
        result = {
            "port": port,
            "status": "closed",
            "service": self._get_service_name(port),
            "response_time": None
        }

        try:
            start_time = time.time()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            connect_result = sock.connect_ex((host, port))
            end_time = time.time()

            if connect_result == 0:
                result["status"] = "open"
                result["response_time"] = round((end_time - start_time) * 1000, 2)

                # Try to grab banner
                try:
                    sock.settimeout(2)
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    if banner:
                        result["banner"] = banner[:200]
                except:
                    pass

            sock.close()
        except socket.gaierror:
            result["status"] = "error"
            result["error"] = "Hostname could not be resolved"
        except socket.error:
            result["status"] = "error"
            result["error"] = "Socket error"

        return result

    def scan_ports(self, host: str, ports: List[int]) -> List[Dict]:
        """Scan multiple ports using multi-threading."""
        results = []

        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            futures = {
                executor.submit(self.scan_single_port, host, port): port
                for port in ports
            }

            for future in as_completed(futures):
                result = future.result()
                results.append(result)

        # Sort by port number
        results.sort(key=lambda x: x["port"])
        return results

    def scan_common_ports(self, host: str) -> List[Dict]:
        """Scan common ports."""
        from config import COMMON_PORTS
        return self.scan_ports(host, COMMON_PORTS)

    def scan_port_range(self, host: str, start_port: int, end_port: int) -> List[Dict]:
        """Scan a range of ports."""
        ports = list(range(start_port, end_port + 1))
        return self.scan_ports(host, ports)

    @staticmethod
    def _get_service_name(port: int) -> str:
        """Get common service name for a port."""
        services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 69: "TFTP", 80: "HTTP", 110: "POP3",
            111: "RPC", 135: "MS-RPC", 139: "NetBIOS", 143: "IMAP",
            161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
            993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
            8080: "HTTP-Alt"
        }
        return services.get(port, "Unknown")

    @staticmethod
    def is_valid_host(host: str) -> bool:
        """Check if a hostname/IP is valid."""
        try:
            socket.gethostbyname(host)
            return True
        except socket.gaierror:
            return False

    @staticmethod
    def get_local_ip() -> str:
        """Get the local machine IP address."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except:
            return "127.0.0.1"