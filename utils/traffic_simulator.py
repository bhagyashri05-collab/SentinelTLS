"""
Traffic simulator for generating demo traffic patterns
Creates normal and malicious traffic patterns for testing
"""

import random
import time
from scapy.all import IP, TCP, UDP, Raw, wrpcap
from datetime import datetime
from pathlib import Path
from typing import List
import numpy as np
import sys
import os

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from utils.config import PCAP_DIR


class TrafficSimulator:
    """Generate simulated network traffic for demo purposes"""
    
    def __init__(self):
        self.packets = []
        self.normal_ips = [
            "192.168.1.100", "192.168.1.101", "192.168.1.102",
            "10.0.0.50", "10.0.0.51"
        ]
        self.external_ips = [
            "8.8.8.8", "1.1.1.1", "142.250.185.46",  # Google, Cloudflare
            "172.217.14.206", "151.101.1.140"
        ]
        self.malicious_ips = [
            "45.142.212.61", "185.220.101.34", "91.219.237.244",
            "103.253.145.28", "194.165.16.10"
        ]
    
    def generate_normal_traffic(self, duration: int = 60, rate: int = 10) -> List:
        """
        Generate normal HTTPS/DNS traffic
        
        Args:
            duration: Duration in seconds
            rate: Packets per second
            
        Returns:
            List of packets
        """
        print(f"[*] Generating normal traffic for {duration}s at {rate} pps...")
        packets = []
        
        start_time = time.time()
        
        for i in range(duration * rate):
            # Random source and destination
            src_ip = random.choice(self.normal_ips)
            dst_ip = random.choice(self.external_ips)
            
            # HTTPS traffic (port 443)
            if random.random() < 0.7:
                src_port = random.randint(49152, 65535)
                dst_port = 443
                
                # Variable packet sizes (typical HTTPS)
                pkt_size = random.randint(100, 1500)
                payload = Raw(b"X" * pkt_size)
                
                pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port) / payload
            
            # DNS traffic (port 53)
            else:
                src_port = random.randint(49152, 65535)
                dst_port = 53
                pkt_size = random.randint(50, 200)
                payload = Raw(b"X" * pkt_size)
                
                pkt = IP(src=src_ip, dst=dst_ip) / UDP(sport=src_port, dport=dst_port) / payload
            
            packets.append(pkt)
            
            # Random inter-arrival time (normal distribution)
            time.sleep(random.gauss(1/rate, 0.1/rate))
        
        print(f"[+] Generated {len(packets)} normal packets")
        return packets
    
    def generate_malware_c2_traffic(self, duration: int = 60) -> List:
        """
        Generate malware C2 beaconing pattern
        Regular intervals, small packets
        
        Args:
            duration: Duration in seconds
            
        Returns:
            List of packets
        """
        print(f"[*] Generating malware C2 traffic for {duration}s...")
        packets = []
        
        src_ip = random.choice(self.normal_ips)
        c2_server = random.choice(self.malicious_ips)
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([8080, 443, 8443, 4444])
        
        # Beaconing every 5 seconds
        beacon_interval = 5
        num_beacons = duration // beacon_interval
        
        for i in range(num_beacons):
            # Small beacon packet (50-150 bytes)
            pkt_size = random.randint(50, 150)
            payload = Raw(b"X" * pkt_size)
            
            # Outbound beacon
            pkt_out = IP(src=src_ip, dst=c2_server) / TCP(sport=src_port, dport=dst_port) / payload
            packets.append(pkt_out)
            
            # Response from C2
            response_size = random.randint(50, 200)
            response_payload = Raw(b"Y" * response_size)
            pkt_in = IP(src=c2_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port) / response_payload
            packets.append(pkt_in)
            
            # Regular interval (key indicator)
            time.sleep(beacon_interval)
        
        print(f"[+] Generated {len(packets)} C2 beacon packets")
        return packets
    
    def generate_exfiltration_traffic(self, duration: int = 30) -> List:
        """
        Generate data exfiltration pattern
        Large upload bursts
        
        Args:
            duration: Duration in seconds
            
        Returns:
            List of packets
        """
        print(f"[*] Generating data exfiltration traffic for {duration}s...")
        packets = []
        
        src_ip = random.choice(self.normal_ips)
        exfil_server = random.choice(self.malicious_ips)
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([443, 8080, 9443])
        
        # Burst upload
        num_packets = random.randint(100, 200)
        
        for i in range(num_packets):
            # Large outbound packets (800-1400 bytes)
            pkt_size = random.randint(800, 1400)
            payload = Raw(b"D" * pkt_size)
            
            pkt = IP(src=src_ip, dst=exfil_server) / TCP(sport=src_port, dport=dst_port) / payload
            packets.append(pkt)
            
            # Small ACKs from server
            if i % 5 == 0:
                ack = IP(src=exfil_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port) / Raw(b"A" * 60)
                packets.append(ack)
            
            # Rapid transmission
            time.sleep(duration / num_packets)
        
        print(f"[+] Generated {len(packets)} exfiltration packets")
        return packets
    
    def generate_ransomware_traffic(self, duration: int = 20) -> List:
        """
        Generate ransomware-like traffic
        Multiple rapid connections
        
        Args:
            duration: Duration in seconds
            
        Returns:
            List of packets
        """
        print(f"[*] Generating ransomware traffic for {duration}s...")
        packets = []
        
        src_ip = random.choice(self.normal_ips)
        
        # Multiple C2 servers
        num_servers = random.randint(3, 5)
        
        for server_idx in range(num_servers):
            dst_ip = random.choice(self.malicious_ips)
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([443, 8080, 7777])
            
            # Rapid connection attempts
            num_packets = random.randint(20, 40)
            
            for i in range(num_packets):
                # Medium-sized packets (300-700 bytes)
                pkt_size = random.randint(300, 700)
                payload = Raw(b"R" * pkt_size)
                
                pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port) / payload
                packets.append(pkt)
                
                # Very rapid (burst)
                time.sleep(0.05)
        
        print(f"[+] Generated {len(packets)} ransomware packets")
        return packets
    
    def save_to_pcap(self, packets: List, filename: str):
        """Save packets to PCAP file"""
        pcap_path = PCAP_DIR / filename
        wrpcap(str(pcap_path), packets)
        print(f"[+] Saved {len(packets)} packets to {pcap_path}")
        return pcap_path
    
    def generate_mixed_traffic(self, duration: int = 120):
        """Generate mixed normal and malicious traffic"""
        print(f"\n[*] Generating mixed traffic scenario ({duration}s)...")
        
        all_packets = []
        
        # 70% normal traffic
        normal_duration = int(duration * 0.7)
        normal_packets = self.generate_normal_traffic(duration=normal_duration, rate=5)
        all_packets.extend(normal_packets)
        
        # 10% C2 traffic
        c2_packets = self.generate_malware_c2_traffic(duration=20)
        all_packets.extend(c2_packets)
        
        # 10% exfiltration
        exfil_packets = self.generate_exfiltration_traffic(duration=15)
        all_packets.extend(exfil_packets)
        
        # 10% ransomware
        ransomware_packets = self.generate_ransomware_traffic(duration=10)
        all_packets.extend(ransomware_packets)
        
        # Shuffle to mix patterns
        random.shuffle(all_packets)
        
        # Save to PCAP
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"mixed_traffic_{timestamp}.pcap"
        pcap_path = self.save_to_pcap(all_packets, filename)
        
        print(f"\n[+] Mixed traffic PCAP created: {pcap_path}")
        print(f"    Total packets: {len(all_packets)}")
        print(f"    Normal: {len(normal_packets)}")
        print(f"    Malware C2: {len(c2_packets)}")
        print(f"    Exfiltration: {len(exfil_packets)}")
        print(f"    Ransomware: {len(ransomware_packets)}")
        
        return pcap_path


def main():
    """CLI for traffic simulator"""
    import argparse
    
    parser = argparse.ArgumentParser(description="SentinelTLS Traffic Simulator")
    parser.add_argument("--mode", choices=["normal", "malware_c2", "exfiltration", "ransomware", "mixed"],
                       default="mixed", help="Traffic pattern to generate")
    parser.add_argument("--duration", type=int, default=60, help="Duration in seconds")
    parser.add_argument("--output", type=str, help="Output PCAP filename")
    
    args = parser.parse_args()
    
    simulator = TrafficSimulator()
    
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║         SentinelTLS Traffic Simulator                     ║
    ║  Generate Demo Traffic Patterns for Testing               ║
    ╚═══════════════════════════════════════════════════════════╝
    """)
    
    if args.mode == "normal":
        packets = simulator.generate_normal_traffic(duration=args.duration)
        filename = args.output or f"normal_traffic_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        simulator.save_to_pcap(packets, filename)
    
    elif args.mode == "malware_c2":
        packets = simulator.generate_malware_c2_traffic(duration=args.duration)
        filename = args.output or f"malware_c2_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        simulator.save_to_pcap(packets, filename)
    
    elif args.mode == "exfiltration":
        packets = simulator.generate_exfiltration_traffic(duration=args.duration)
        filename = args.output or f"exfiltration_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        simulator.save_to_pcap(packets, filename)
    
    elif args.mode == "ransomware":
        packets = simulator.generate_ransomware_traffic(duration=args.duration)
        filename = args.output or f"ransomware_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        simulator.save_to_pcap(packets, filename)
    
    elif args.mode == "mixed":
        simulator.generate_mixed_traffic(duration=args.duration)
    
    print("\n[+] Traffic generation complete!")


if __name__ == "__main__":
    main()
