#!/usr/bin/env python3
import sys
import os
import time
from collections import defaultdict
from datetime import datetime

if os.geteuid() != 0:
    sys.exit(1)

try:
    from scapy.all import (
        ARP,
        sniff,
        getmacbyip,
        conf
    )
except ImportError:
    print("Scapy is not installed")
    sys.exit(1)


class ARPDetector:
    def __init__(self, gateway_ip: str, interface: str = None):
        self.gateway_ip = gateway_ip
        self.interface = interface or conf.iface
        
        # Get legitimate gateway MAC at startup
        print(f"Resolving legitimate gateway MAC...")
        self.legitimate_gateway_mac = getmacbyip(gateway_ip)
        
        if not self.legitimate_gateway_mac:
            print(f"Warning: Could not resolve gateway MAC for {gateway_ip}")
            self.legitimate_gateway_mac = None
        else:
            print(f"Gateway {gateway_ip} -> {self.legitimate_gateway_mac}")
        
        # Tracking data structures
        self.ip_to_mac = {}           # IP -> MAC mapping
        self.mac_to_ips = defaultdict(set)  # MAC -> set of IPs
        self.arp_reply_count = defaultdict(int)  # MAC -> reply count
        self.last_reset = time.time()
        
        # Detection thresholds
        self.reply_threshold = 10     # Max ARP replies per MAC per minute
        self.alert_count = 0
    
    def _log_alert(self, alert_type: str, message: str, severity: str = "WARNING"):
        """Log a detection alert."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.alert_count += 1
        
        severity_colors = {
            "INFO": "\033[94m",      # Blue
            "WARNING": "\033[93m",   # Yellow
            "CRITICAL": "\033[91m",  # Red
        }
        reset = "\033[0m"
        color = severity_colors.get(severity, "")
        
        print(f"{color}[{timestamp}] [{severity}] {alert_type}: {message}{reset}")
    
    def _check_gateway_spoofing(self, packet):
        if packet[ARP].psrc == self.gateway_ip:
            if self.legitimate_gateway_mac and packet[ARP].hwsrc != self.legitimate_gateway_mac:
                self._log_alert(
                    "GATEWAY SPOOFING",
                    f"Device {packet[ARP].hwsrc} is impersonating gateway {self.gateway_ip}! "
                    f"(Legitimate MAC: {self.legitimate_gateway_mac})",
                    "CRITICAL"
                )
                return True
        return False
    
    def _check_duplicate_mac(self, packet):
        src_ip = packet[ARP].psrc
        src_mac = packet[ARP].hwsrc
        
        # Update mappings
        old_mac = self.ip_to_mac.get(src_ip)
        if old_mac and old_mac != src_mac:
            self._log_alert(
                "MAC CHANGE",
                f"IP {src_ip} changed from {old_mac} to {src_mac}",
                "WARNING"
            )
        
        self.ip_to_mac[src_ip] = src_mac
        self.mac_to_ips[src_mac].add(src_ip)
        
        # Check if MAC has multiple IPs (excluding broadcast/multicast)
        ips_for_mac = self.mac_to_ips[src_mac]
        if len(ips_for_mac) > 1 and not src_mac.startswith("ff:"):
            self._log_alert(
                "DUPLICATE MAC",
                f"MAC {src_mac} claims multiple IPs: {ips_for_mac}",
                "CRITICAL"
            )
            return True
        return False
    
    def _check_arp_flood(self, packet):
        src_mac = packet[ARP].hwsrc
        
        # Reset counters every minute
        current_time = time.time()
        if current_time - self.last_reset > 60:
            self.arp_reply_count.clear()
            self.last_reset = current_time
        
        self.arp_reply_count[src_mac] += 1
        
        if self.arp_reply_count[src_mac] > self.reply_threshold:
            self._log_alert(
                "ARP FLOOD",
                f"MAC {src_mac} sent {self.arp_reply_count[src_mac]} ARP replies in last minute",
                "WARNING"
            )
            return True
        return False
    
    def _process_packet(self, packet):
        if not packet.haslayer(ARP):
            return
        
        arp = packet[ARP]
        
        # Only analyze ARP replies (op=2)
        if arp.op != 2:
            return
        
        # Run all detection checks
        self._check_gateway_spoofing(packet)
        self._check_duplicate_mac(packet)
        self._check_arp_flood(packet)
    
    def start(self):
        """Start monitoring for ARP spoofing."""
        print(f"""
    ARP Spoofing Detection Tool
    
    [*] Interface: {self.interface}
    [*] Gateway: {self.gateway_ip} ({self.legitimate_gateway_mac})
    [*] Press Ctrl+C to stop
        """)
        
        try:
            # Capture only ARP packets
            sniff(
                filter="arp",
                iface=self.interface,
                prn=self._process_packet,
                store=False
            )
        except KeyboardInterrupt:
            print(f"\n[*] Stopped. Total alerts: {self.alert_count}")


def main():
    """Main entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="ARP Spoofing Detection Tool"
    )
    parser.add_argument(
        "-g", "--gateway",
        required=True,
        help="Gateway IP address to monitor"
    )
    parser.add_argument(
        "-i", "--interface",
        default=None,
        help="Network interface (default: auto-detect)"
    )
    
    args = parser.parse_args()
    
    detector = ARPDetector(
        gateway_ip=args.gateway,
        interface=args.interface
    )
    detector.start()


if __name__ == "__main__":
    main()
