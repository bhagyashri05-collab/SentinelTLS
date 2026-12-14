"""
Traffic parser for extracting metadata from encrypted network traffic
Supports PCAP files and live capture (when available)
"""

import pyshark
from scapy.all import rdpcap, IP, TCP, UDP
from typing import Dict, List, Optional
from datetime import datetime
import pandas as pd
from pathlib import Path
from collections import defaultdict


class TrafficParser:
    """Parse network traffic and extract flow-level metadata"""
    
    def __init__(self):
        self.flows = defaultdict(lambda: {
            'packets': [],
            'timestamps': [],
            'sizes': [],
            'directions': [],
            'start_time': None,
            'end_time': None
        })
    
    def parse_pcap_file(self, pcap_path: Path) -> List[Dict]:
        """
        Parse PCAP file and extract flow metadata
        
        Args:
            pcap_path: Path to PCAP file
            
        Returns:
            List of flow dictionaries with metadata
        """
        print(f"[*] Parsing PCAP file: {pcap_path}")
        
        try:
            # Use scapy for faster parsing
            packets = rdpcap(str(pcap_path))
            
            for pkt in packets:
                if IP in pkt:
                    self._process_packet(pkt)
            
            # Extract flow features
            flows_data = self._extract_flow_features()
            print(f"[+] Extracted {len(flows_data)} flows from PCAP")
            
            return flows_data
            
        except Exception as e:
            print(f"[!] Error parsing PCAP: {e}")
            return []
    
    def parse_live_capture(self, interface: str, duration: int = 60) -> List[Dict]:
        """
        Capture live traffic (requires tshark/Wireshark)
        
        Args:
            interface: Network interface name
            duration: Capture duration in seconds
            
        Returns:
            List of flow dictionaries
        """
        print(f"[*] Starting live capture on {interface} for {duration}s")
        
        try:
            capture = pyshark.LiveCapture(interface=interface)
            capture.sniff(timeout=duration)
            
            for pkt in capture:
                self._process_pyshark_packet(pkt)
            
            flows_data = self._extract_flow_features()
            print(f"[+] Captured {len(flows_data)} flows")
            
            return flows_data
            
        except Exception as e:
            print(f"[!] Error in live capture: {e}")
            print("[!] Make sure Wireshark/tshark is installed")
            return []
    
    def _process_packet(self, pkt):
        """Process individual packet (scapy format)"""
        if IP not in pkt:
            return
        
        # Extract basic info
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        protocol = pkt[IP].proto
        
        src_port = dst_port = 0
        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        
        # Create flow ID (bidirectional)
        flow_id = self._create_flow_id(src_ip, dst_ip, src_port, dst_port, protocol)
        
        # Determine direction (0 = forward, 1 = backward)
        direction = self._get_packet_direction(flow_id, src_ip, dst_ip, src_port, dst_port)
        
        # Store packet metadata
        flow = self.flows[flow_id]
        
        if flow['start_time'] is None:
            flow['start_time'] = pkt.time
            flow['src_ip'] = src_ip
            flow['dst_ip'] = dst_ip
            flow['src_port'] = src_port
            flow['dst_port'] = dst_port
            flow['protocol'] = protocol
        
        flow['end_time'] = pkt.time
        flow['packets'].append(pkt)
        flow['timestamps'].append(float(pkt.time))
        flow['sizes'].append(len(pkt))
        flow['directions'].append(direction)
    
    def _process_pyshark_packet(self, pkt):
        """Process packet from pyshark live capture"""
        try:
            if not hasattr(pkt, 'ip'):
                return
            
            src_ip = pkt.ip.src
            dst_ip = pkt.ip.dst
            protocol = int(pkt.ip.proto)
            
            src_port = dst_port = 0
            if hasattr(pkt, 'tcp'):
                src_port = int(pkt.tcp.srcport)
                dst_port = int(pkt.tcp.dstport)
            elif hasattr(pkt, 'udp'):
                src_port = int(pkt.udp.srcport)
                dst_port = int(pkt.udp.dstport)
            
            flow_id = self._create_flow_id(src_ip, dst_ip, src_port, dst_port, protocol)
            direction = self._get_packet_direction(flow_id, src_ip, dst_ip, src_port, dst_port)
            
            flow = self.flows[flow_id]
            
            timestamp = float(pkt.sniff_timestamp)
            pkt_size = int(pkt.length)
            
            if flow['start_time'] is None:
                flow['start_time'] = timestamp
                flow['src_ip'] = src_ip
                flow['dst_ip'] = dst_ip
                flow['src_port'] = src_port
                flow['dst_port'] = dst_port
                flow['protocol'] = protocol
            
            flow['end_time'] = timestamp
            flow['timestamps'].append(timestamp)
            flow['sizes'].append(pkt_size)
            flow['directions'].append(direction)
            
        except Exception as e:
            pass  # Skip malformed packets
    
    def _create_flow_id(self, src_ip: str, dst_ip: str, src_port: int, 
                       dst_port: int, protocol: int) -> str:
        """Create bidirectional flow identifier"""
        # Sort IPs and ports to make flow bidirectional
        if src_ip < dst_ip:
            return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        else:
            return f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
    
    def _get_packet_direction(self, flow_id: str, src_ip: str, dst_ip: str,
                             src_port: int, dst_port: int) -> int:
        """Determine packet direction (0=forward, 1=backward)"""
        # Forward direction is from smaller IP to larger IP
        if src_ip < dst_ip:
            return 0
        else:
            return 1
    
    def _extract_flow_features(self) -> List[Dict]:
        """Extract statistical features from flows"""
        flows_data = []
        
        for flow_id, flow in self.flows.items():
            # Skip flows with too few packets or invalid data
            if not flow.get('packets') or len(flow['packets']) < 2:
                continue
            
            if not flow.get('timestamps') or len(flow['timestamps']) < 2:
                continue
            
            # Calculate inter-arrival times
            timestamps = flow['timestamps']
            inter_arrival_times = [timestamps[i+1] - timestamps[i] 
                                  for i in range(len(timestamps)-1)]
            
            # Calculate direction statistics
            forward_pkts = sum(1 for d in flow['directions'] if d == 0)
            backward_pkts = sum(1 for d in flow['directions'] if d == 1)
            
            # Calculate byte statistics
            forward_bytes = sum(size for size, direction in zip(flow['sizes'], flow['directions']) 
                              if direction == 0)
            backward_bytes = sum(size for size, direction in zip(flow['sizes'], flow['directions']) 
                                if direction == 1)
            
            try:
                flow_data = {
                    'flow_id': str(flow_id),
                    'src_ip': str(flow.get('src_ip', '0.0.0.0')),
                    'dst_ip': str(flow.get('dst_ip', '0.0.0.0')),
                    'src_port': int(flow.get('src_port', 0)),
                    'dst_port': int(flow.get('dst_port', 0)),
                    'protocol': int(flow.get('protocol', 6)),
                    'start_time': float(flow.get('start_time', 0)),
                    'end_time': float(flow.get('end_time', 0)),
                    'duration': float(flow['end_time'] - flow['start_time']) if flow.get('end_time') and flow.get('start_time') else 0.0,
                    'packet_count': int(len(flow.get('packets', []))),
                    'total_bytes': int(sum(flow.get('sizes', [0]))),
                    'avg_pkt_size': float(sum(flow['sizes']) / len(flow['sizes'])) if flow.get('sizes') else 0.0,
                    'std_pkt_size': float(pd.Series(flow['sizes']).std()) if flow.get('sizes') and len(flow['sizes']) > 1 else 0.0,
                    'min_pkt_size': int(min(flow['sizes'])) if flow.get('sizes') else 0,
                    'max_pkt_size': int(max(flow['sizes'])) if flow.get('sizes') else 0,
                    'forward_pkt_count': int(forward_pkts),
                    'backward_pkt_count': int(backward_pkts),
                    'forward_bytes': int(forward_bytes),
                    'backward_bytes': int(backward_bytes),
                    'avg_inter_arrival_time': float(sum(inter_arrival_times) / len(inter_arrival_times)) if inter_arrival_times else 0.0,
                    'std_inter_arrival_time': float(pd.Series(inter_arrival_times).std()) if len(inter_arrival_times) > 1 else 0.0,
                }
            except Exception as e:
                print(f"[!] Error extracting flow features: {e}")
                continue
            
            flows_data.append(flow_data)
        
        return flows_data
    
    def reset(self):
        """Clear stored flows"""
        self.flows.clear()
