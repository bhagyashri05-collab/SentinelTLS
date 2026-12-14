"""
Generate realistic PCAP files with various exploit scenarios
Creates multiple test cases for SentinelTLS threat detection
"""

from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.http import HTTP, HTTPRequest
import random
import time
from datetime import datetime
from pathlib import Path

# Create PCAP directory
PCAP_DIR = Path("data/pcaps")
PCAP_DIR.mkdir(parents=True, exist_ok=True)

print("=" * 70)
print("  SENTINELTLS - PCAP GENERATOR")
print("=" * 70)
print()


def generate_normal_traffic(filename="normal_traffic.pcap", packet_count=100):
    """Generate normal benign traffic"""
    print(f"[*] Generating normal traffic: {filename}")
    
    packets = []
    src_ip = "192.168.1.100"
    
    # Normal web browsing
    dst_ips = ["8.8.8.8", "1.1.1.1", "172.217.164.110", "151.101.1.140"]
    
    for i in range(packet_count):
        dst_ip = random.choice(dst_ips)
        src_port = random.randint(49152, 65535)
        dst_port = random.choice([80, 443, 53])
        
        # TCP packets
        if dst_port in [80, 443]:
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="S")
            packets.append(pkt)
            
            # Response
            pkt = IP(src=dst_ip, dst=src_ip) / TCP(sport=dst_port, dport=src_port, flags="SA")
            packets.append(pkt)
            
            # Data transfer
            for _ in range(random.randint(5, 15)):
                data = b"X" * random.randint(100, 1500)
                pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="PA") / Raw(load=data)
                packets.append(pkt)
        
        # DNS queries
        elif dst_port == 53:
            domains = ["google.com", "github.com", "stackoverflow.com", "microsoft.com"]
            pkt = IP(src=src_ip, dst=dst_ip) / UDP(sport=src_port, dport=53) / DNS(rd=1, qd=DNSQR(qname=random.choice(domains)))
            packets.append(pkt)
        
        time.sleep(0.001)
    
    wrpcap(str(PCAP_DIR / filename), packets)
    print(f"[+] Generated {len(packets)} packets")
    return len(packets)


def generate_malware_c2_traffic(filename="malware_c2.pcap", beacon_count=50):
    """Generate malware C2 beaconing traffic"""
    print(f"[*] Generating malware C2 traffic: {filename}")
    
    packets = []
    src_ip = "192.168.1.105"
    c2_server = "203.0.113.50"  # Suspicious external IP
    src_port = random.randint(49152, 65535)
    dst_port = 443  # HTTPS to evade detection
    
    # Regular beaconing pattern (every 5-10 seconds)
    for i in range(beacon_count):
        # Beacon request (small, consistent size)
        beacon_data = b"BEACON_" + str(i).encode() + b"_" + b"X" * 128
        
        # SYN
        pkt = IP(src=src_ip, dst=c2_server) / TCP(sport=src_port, dport=dst_port, flags="S")
        packets.append(pkt)
        
        # SYN-ACK
        pkt = IP(src=c2_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port, flags="SA")
        packets.append(pkt)
        
        # ACK
        pkt = IP(src=src_ip, dst=c2_server) / TCP(sport=src_port, dport=dst_port, flags="A")
        packets.append(pkt)
        
        # Beacon data
        pkt = IP(src=src_ip, dst=c2_server) / TCP(sport=src_port, dport=dst_port, flags="PA") / Raw(load=beacon_data)
        packets.append(pkt)
        
        # C2 response (commands)
        response_data = b"CMD_OK_" + b"Y" * 64
        pkt = IP(src=c2_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port, flags="PA") / Raw(load=response_data)
        packets.append(pkt)
        
        # FIN
        pkt = IP(src=src_ip, dst=c2_server) / TCP(sport=src_port, dport=dst_port, flags="FA")
        packets.append(pkt)
        
        time.sleep(0.01)  # Regular interval
    
    wrpcap(str(PCAP_DIR / filename), packets)
    print(f"[+] Generated {len(packets)} packets with C2 beaconing pattern")
    return len(packets)


def generate_data_exfiltration(filename="data_exfiltration.pcap", burst_size=200):
    """Generate data exfiltration traffic"""
    print(f"[*] Generating data exfiltration traffic: {filename}")
    
    packets = []
    src_ip = "192.168.1.110"
    exfil_server = "198.51.100.75"  # External server
    src_port = random.randint(49152, 65535)
    dst_port = 443
    
    # Connection setup
    pkt = IP(src=src_ip, dst=exfil_server) / TCP(sport=src_port, dport=dst_port, flags="S")
    packets.append(pkt)
    pkt = IP(src=exfil_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port, flags="SA")
    packets.append(pkt)
    pkt = IP(src=src_ip, dst=exfil_server) / TCP(sport=src_port, dport=dst_port, flags="A")
    packets.append(pkt)
    
    # Large data upload (high upload/download ratio)
    total_bytes = 0
    for i in range(burst_size):
        # Large outbound packets (data being stolen)
        data_size = random.randint(1200, 1500)
        data = b"EXFIL_DATA_" + b"S" * data_size  # Sensitive data
        pkt = IP(src=src_ip, dst=exfil_server) / TCP(sport=src_port, dport=dst_port, flags="PA") / Raw(load=data)
        packets.append(pkt)
        total_bytes += data_size
        
        # Small ACK responses
        if i % 10 == 0:
            pkt = IP(src=exfil_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port, flags="A") / Raw(load=b"ACK")
            packets.append(pkt)
        
        time.sleep(0.001)
    
    # Connection teardown
    pkt = IP(src=src_ip, dst=exfil_server) / TCP(sport=src_port, dport=dst_port, flags="FA")
    packets.append(pkt)
    
    wrpcap(str(PCAP_DIR / filename), packets)
    print(f"[+] Generated {len(packets)} packets, {total_bytes:,} bytes exfiltrated")
    return len(packets)


def generate_ransomware_traffic(filename="ransomware.pcap", target_count=100):
    """Generate ransomware-like traffic"""
    print(f"[*] Generating ransomware traffic: {filename}")
    
    packets = []
    src_ip = "192.168.1.115"
    ransom_server = "185.220.101.50"  # Tor exit node
    
    # Initial key exchange (rapid burst)
    src_port = random.randint(49152, 65535)
    dst_port = 443
    
    # Connection setup
    pkt = IP(src=src_ip, dst=ransom_server) / TCP(sport=src_port, dport=dst_port, flags="S")
    packets.append(pkt)
    pkt = IP(src=ransom_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port, flags="SA")
    packets.append(pkt)
    
    # Rapid key exchange (characteristic of ransomware)
    for i in range(target_count):
        # Small, rapid packets (encryption keys)
        key_data = b"KEY_" + str(i).encode() + b"_" + b"K" * 256
        pkt = IP(src=src_ip, dst=ransom_server) / TCP(sport=src_port, dport=dst_port, flags="PA") / Raw(load=key_data)
        packets.append(pkt)
        
        # Response
        pkt = IP(src=ransom_server, dst=src_ip) / TCP(sport=dst_port, dport=src_port, flags="PA") / Raw(load=b"OK")
        packets.append(pkt)
        
        time.sleep(0.0001)  # Very rapid
    
    # Payment server connection
    bitcoin_server = "185.220.102.60"
    src_port2 = random.randint(49152, 65535)
    
    pkt = IP(src=src_ip, dst=bitcoin_server) / TCP(sport=src_port2, dport=443, flags="S")
    packets.append(pkt)
    pkt = IP(src=bitcoin_server, dst=src_ip) / TCP(sport=443, dport=src_port2, flags="SA")
    packets.append(pkt)
    
    # Ransom note upload
    ransom_note = b"RANSOM_NOTE_YOUR_FILES_ARE_ENCRYPTED_PAY_BITCOIN_" * 10
    pkt = IP(src=src_ip, dst=bitcoin_server) / TCP(sport=src_port2, dport=443, flags="PA") / Raw(load=ransom_note)
    packets.append(pkt)
    
    wrpcap(str(PCAP_DIR / filename), packets)
    print(f"[+] Generated {len(packets)} packets with ransomware pattern")
    return len(packets)


def generate_port_scan(filename="port_scan.pcap", target_ports=100):
    """Generate port scanning traffic"""
    print(f"[*] Generating port scan traffic: {filename}")
    
    packets = []
    src_ip = "192.168.1.200"
    target_ip = "192.168.1.1"
    src_port = random.randint(49152, 65535)
    
    # SYN scan across many ports
    for port in range(1, target_ports + 1):
        pkt = IP(src=src_ip, dst=target_ip) / TCP(sport=src_port, dport=port, flags="S")
        packets.append(pkt)
        
        # Some ports respond
        if random.random() < 0.1:
            pkt = IP(src=target_ip, dst=src_ip) / TCP(sport=port, dport=src_port, flags="SA")
            packets.append(pkt)
            pkt = IP(src=src_ip, dst=target_ip) / TCP(sport=src_port, dport=port, flags="R")
            packets.append(pkt)
        
        time.sleep(0.0001)
    
    wrpcap(str(PCAP_DIR / filename), packets)
    print(f"[+] Generated {len(packets)} packets (port scan)")
    return len(packets)


def generate_dns_tunneling(filename="dns_tunneling.pcap", query_count=50):
    """Generate DNS tunneling traffic"""
    print(f"[*] Generating DNS tunneling traffic: {filename}")
    
    packets = []
    src_ip = "192.168.1.120"
    dns_server = "8.8.8.8"
    src_port = random.randint(49152, 65535)
    
    # Suspicious long DNS queries (data exfiltration via DNS)
    for i in range(query_count):
        # Encode data in subdomain
        data_chunk = ''.join(random.choices('abcdef0123456789', k=63))
        suspicious_domain = f"{data_chunk}.exfil.malicious-domain.com"
        
        pkt = IP(src=src_ip, dst=dns_server) / UDP(sport=src_port, dport=53) / DNS(rd=1, qd=DNSQR(qname=suspicious_domain))
        packets.append(pkt)
        
        time.sleep(0.01)
    
    wrpcap(str(PCAP_DIR / filename), packets)
    print(f"[+] Generated {len(packets)} packets (DNS tunneling)")
    return len(packets)


def generate_mixed_threats(filename="mixed_threats.pcap"):
    """Generate PCAP with multiple threat types"""
    print(f"[*] Generating mixed threat traffic: {filename}")
    
    all_packets = []
    
    # Normal traffic
    print("  [*] Adding normal traffic...")
    packets = []
    src_ip = "192.168.1.100"
    for i in range(30):
        dst_ip = random.choice(["8.8.8.8", "1.1.1.1"])
        pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=random.randint(49152, 65535), dport=443, flags="S")
        packets.append(pkt)
    all_packets.extend(packets)
    
    # Malware C2
    print("  [*] Adding C2 beaconing...")
    packets = []
    src_ip = "192.168.1.105"
    c2_server = "203.0.113.50"
    for i in range(20):
        pkt = IP(src=src_ip, dst=c2_server) / TCP(sport=50000, dport=443, flags="PA") / Raw(load=b"BEACON_" + b"X" * 128)
        packets.append(pkt)
    all_packets.extend(packets)
    
    # Data exfiltration
    print("  [*] Adding data exfiltration...")
    packets = []
    src_ip = "192.168.1.110"
    exfil_server = "198.51.100.75"
    for i in range(50):
        pkt = IP(src=src_ip, dst=exfil_server) / TCP(sport=51000, dport=443, flags="PA") / Raw(load=b"EXFIL_" + b"S" * 1400)
        packets.append(pkt)
    all_packets.extend(packets)
    
    # Ransomware
    print("  [*] Adding ransomware pattern...")
    packets = []
    src_ip = "192.168.1.115"
    ransom_server = "185.220.101.50"
    for i in range(30):
        pkt = IP(src=src_ip, dst=ransom_server) / TCP(sport=52000, dport=443, flags="PA") / Raw(load=b"KEY_" + b"K" * 256)
        packets.append(pkt)
    all_packets.extend(packets)
    
    # Port scan
    print("  [*] Adding port scan...")
    packets = []
    src_ip = "192.168.1.200"
    target_ip = "192.168.1.1"
    for port in range(1, 51):
        pkt = IP(src=src_ip, dst=target_ip) / TCP(sport=60000, dport=port, flags="S")
        packets.append(pkt)
    all_packets.extend(packets)
    
    # Shuffle to mix threats
    random.shuffle(all_packets)
    
    wrpcap(str(PCAP_DIR / filename), all_packets)
    print(f"[+] Generated {len(all_packets)} packets (mixed threats)")
    return len(all_packets)


def main():
    """Generate all test PCAP files"""
    
    total_packets = 0
    files_created = []
    
    print("Starting PCAP generation...\n")
    
    # Generate individual threat scenarios
    total_packets += generate_normal_traffic()
    files_created.append("normal_traffic.pcap")
    print()
    
    total_packets += generate_malware_c2_traffic()
    files_created.append("malware_c2.pcap")
    print()
    
    total_packets += generate_data_exfiltration()
    files_created.append("data_exfiltration.pcap")
    print()
    
    total_packets += generate_ransomware_traffic()
    files_created.append("ransomware.pcap")
    print()
    
    total_packets += generate_port_scan()
    files_created.append("port_scan.pcap")
    print()
    
    total_packets += generate_dns_tunneling()
    files_created.append("dns_tunneling.pcap")
    print()
    
    # Generate mixed threats
    total_packets += generate_mixed_threats()
    files_created.append("mixed_threats.pcap")
    print()
    
    # Summary
    print("=" * 70)
    print("  GENERATION COMPLETE")
    print("=" * 70)
    print(f"\n[+] Total packets generated: {total_packets:,}")
    print(f"[+] Total files created: {len(files_created)}")
    print(f"[+] Output directory: {PCAP_DIR.absolute()}")
    print("\n[+] Generated PCAP files:")
    for i, filename in enumerate(files_created, 1):
        filepath = PCAP_DIR / filename
        size = filepath.stat().st_size / 1024  # KB
        print(f"    {i}. {filename} ({size:.1f} KB)")
    
    print("\n[+] You can now upload these files in the SentinelTLS dashboard!")
    print("    Go to: Settings -> Upload PCAP File")
    print()


if __name__ == "__main__":
    main()
