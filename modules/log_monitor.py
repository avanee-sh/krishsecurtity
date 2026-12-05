"""
Windows Event Log Monitor for KRISH-SOC
Monitors Security, System, and Application event logs for suspicious activity.
"""

import win32evtlog
import win32evtlogutil
import win32con
from typing import List, Dict, Optional
from datetime import datetime
import threading
import time


class LogMonitor:
    """Monitors Windows Event Logs for security events."""

    def __init__(self, callback=None):
        self.callback = callback
        self.running = False
        self.thread = None
        self.last_record_ids = {}

    def start(self):
        """Start monitoring event logs in background thread."""
        self.running = True
        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()

    def stop(self):
        """Stop monitoring."""
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)

    def _monitor_loop(self):
        """Main monitoring loop."""
        for log_type in ["Security", "System", "Application"]:
            self.last_record_ids[log_type] = self._get_last_record_id(log_type)

        while self.running:
            for log_type in ["Security", "System", "Application"]:
                try:
                    events = self._get_new_events(log_type)
                    for event in events:
                        if self.callback:
                            self.callback(event)
                except Exception as e:
                    print(f"Error monitoring {log_type}: {e}")

            time.sleep(2)

    def _get_last_record_id(self, log_type: str) -> int:
        """Get the last record ID from a log."""
        try:
            handle = win32evtlog.OpenEventLog(None, log_type)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            events = win32evtlog.ReadEventLog(handle, flags, 0)
            win32evtlog.CloseEventLog(handle)
            if events:
                return events[0].RecordNumber
        except:
            pass
        return 0

    def _get_new_events(self, log_type: str) -> List[Dict]:
        """Get new events from a log since last check."""
        events = []
        try:
            handle = win32evtlog.OpenEventLog(None, log_type)
            flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

            last_id = self.last_record_ids.get(log_type, 0)
            new_events = win32evtlog.ReadEventLog(handle, flags, 0)

            for event in new_events:
                if event.RecordNumber > last_id:
                    events.append({
                        "timestamp": event.TimeGenerated.strftime("%Y-%m-%d %H:%M:%S"),
                        "source": event.SourceName,
                        "event_id": event.EventID,
                        "event_type": event.EventType,
                        "category": event.EventCategory,
                        "message": self._get_event_message(event),
                        "log_type": log_type,
                        "record_number": event.RecordNumber
                    })
                    self.last_record_ids[log_type] = event.RecordNumber

            win32evtlog.CloseEventLog(handle)
        except Exception as e:
            print(f"Error reading {log_type}: {e}")

        return events

    def _get_event_message(self, event) -> str:
        """Extract message from event."""
        try:
            return win32evtlogutil.SafeFormatMessage(event, event.SourceName)
        except:
            return "No message available"


if __name__ == "__main__":
    def on_event(event):
        print(f"[{event['timestamp']}] {event['source']} - ID:{event['event_id']} - {event['message'][:100]}")

    monitor = LogMonitor(callback=on_event)
    monitor.start()
    print("Monitoring Windows Event Logs... Press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        monitor.stop()