"""
Test SentinelTLS with generated PCAP files
Analyzes each PCAP and displays results
"""

import requests
import json
import time
from pathlib import Path
from datetime import datetime

API_URL = "http://localhost:8000"
PCAP_DIR = Path("data/pcaps")

print("=" * 70)
print("  SENTINELTLS - PCAP TESTING SUITE")
print("=" * 70)
print()


def check_api_health():
    """Check if API is running"""
    try:
        response = requests.get(f"{API_URL}/health", timeout=5)
        return response.status_code == 200
    except:
        return False


def upload_and_analyze_pcap(pcap_file):
    """Upload PCAP file and analyze"""
    print(f"\n{'=' * 70}")
    print(f"  Analyzing: {pcap_file.name}")
    print(f"{'=' * 70}")
    
    try:
        # Upload file
        with open(pcap_file, 'rb') as f:
            files = {'file': (pcap_file.name, f, 'application/octet-stream')}
            print(f"[*] Uploading {pcap_file.name}...")
            response = requests.post(f"{API_URL}/analyze/pcap", files=files, timeout=60)
        
        if response.status_code != 200:
            print(f"[!] Error: {response.status_code}")
            print(f"    {response.text}")
            return None
        
        result = response.json()
        
        # Display results
        print(f"\n[+] Analysis Complete!")
        print(f"    Status: {result.get('status', 'unknown')}")
        print(f"    Flows Analyzed: {result.get('flows_analyzed', 0)}")
        print(f"    Threats Detected: {result.get('threats_detected', 0)}")
        
        # Show threat breakdown
        results = result.get('results', [])
        if results:
            print(f"\n[+] Threat Breakdown:")
            
            threat_counts = {}
            for flow in results:
                threat_type = flow.get('threat_type', 'Unknown')
                threat_counts[threat_type] = threat_counts.get(threat_type, 0) + 1
            
            for threat_type, count in sorted(threat_counts.items(), key=lambda x: x[1], reverse=True):
                percentage = (count / len(results)) * 100
                print(f"    - {threat_type}: {count} ({percentage:.1f}%)")
            
            # Show high-confidence threats
            high_conf_threats = [f for f in results if f.get('confidence', 0) > 0.7 and f.get('threat_type') != 'Normal']
            if high_conf_threats:
                print(f"\n[+] High-Confidence Threats ({len(high_conf_threats)}):")
                for i, threat in enumerate(high_conf_threats[:5], 1):
                    print(f"    {i}. {threat.get('threat_type')} - {threat.get('src_ip')} → {threat.get('dst_ip')}")
                    print(f"       Confidence: {threat.get('confidence', 0):.1%}, Risk: {threat.get('risk_level')}")
        
        return result
        
    except Exception as e:
        print(f"[!] Error analyzing {pcap_file.name}: {e}")
        return None


def get_system_statistics():
    """Get overall system statistics"""
    try:
        response = requests.get(f"{API_URL}/statistics", timeout=5)
        if response.status_code == 200:
            return response.json()
    except:
        pass
    return None


def main():
    """Run PCAP tests"""
    
    # Check API
    print("[*] Checking API status...")
    if not check_api_health():
        print("[!] ERROR: API is not running!")
        print("    Start the API with: python backend/api.py")
        return
    print("[+] API is running\n")
    
    # Check for PCAP files
    if not PCAP_DIR.exists():
        print(f"[!] PCAP directory not found: {PCAP_DIR}")
        print("    Run: python generate_test_pcaps.py")
        return
    
    pcap_files = list(PCAP_DIR.glob("*.pcap"))
    if not pcap_files:
        print(f"[!] No PCAP files found in {PCAP_DIR}")
        print("    Run: python generate_test_pcaps.py")
        return
    
    print(f"[+] Found {len(pcap_files)} PCAP files\n")
    
    # Analyze each PCAP
    results_summary = []
    
    for pcap_file in sorted(pcap_files):
        result = upload_and_analyze_pcap(pcap_file)
        if result:
            results_summary.append({
                'filename': pcap_file.name,
                'flows': result.get('flows_analyzed', 0),
                'threats': result.get('threats_detected', 0)
            })
        time.sleep(1)  # Brief pause between uploads
    
    # Overall summary
    print(f"\n{'=' * 70}")
    print("  OVERALL SUMMARY")
    print(f"{'=' * 70}\n")
    
    if results_summary:
        total_flows = sum(r['flows'] for r in results_summary)
        total_threats = sum(r['threats'] for r in results_summary)
        
        print(f"[+] Files Analyzed: {len(results_summary)}")
        print(f"[+] Total Flows: {total_flows}")
        print(f"[+] Total Threats: {total_threats}")
        print(f"[+] Detection Rate: {(total_threats/total_flows*100) if total_flows > 0 else 0:.1f}%")
        
        print(f"\n[+] Per-File Results:")
        for r in results_summary:
            detection_rate = (r['threats']/r['flows']*100) if r['flows'] > 0 else 0
            print(f"    - {r['filename']:<30} {r['flows']:>4} flows, {r['threats']:>4} threats ({detection_rate:>5.1f}%)")
    
    # Get system statistics
    print(f"\n[*] Fetching system statistics...")
    stats = get_system_statistics()
    if stats:
        print(f"\n[+] System Statistics:")
        
        if 'threats' in stats:
            threat_stats = stats['threats']
            print(f"    Total Alerts: {threat_stats.get('total_alerts', 0)}")
            
            if 'alerts_by_type' in threat_stats:
                print(f"    Alerts by Type:")
                for threat_type, count in threat_stats['alerts_by_type'].items():
                    print(f"      - {threat_type}: {count}")
        
        if 'prevention' in stats:
            prev_stats = stats['prevention']
            print(f"    Prevention Actions: {prev_stats.get('total_actions', 0)}")
            print(f"    Active Blocks: {prev_stats.get('active_blocks', 0)}")
    
    print(f"\n{'=' * 70}")
    print("  TESTING COMPLETE")
    print(f"{'=' * 70}")
    print(f"\n[+] View results in dashboard: http://localhost:8501")
    print(f"[+] Check API docs: http://localhost:8000/docs")
    print()


if __name__ == "__main__":
    main()
