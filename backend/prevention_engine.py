"""
Prevention and response engine
Simulates automated prevention actions (blocking, throttling, isolation)
"""

from typing import Dict, List
from datetime import datetime, timedelta
from collections import defaultdict
from utils.config import (
    PREVENTION_ENABLED, AUTO_BLOCK_THRESHOLD,
    BLOCK_DURATION, PREVENTION_ACTIONS
)


class PreventionEngine:
    """Automated threat prevention and response"""
    
    def __init__(self):
        self.blocked_ips = {}  # {ip: {'blocked_at': timestamp, 'reason': str, 'alert_id': str}}
        self.throttled_ips = {}  # {ip: {'rate_limit': int, 'started_at': timestamp}}
        self.isolated_hosts = {}  # {ip: {'isolated_at': timestamp, 'reason': str}}
        self.action_history = []
        self.enabled = PREVENTION_ENABLED
    
    def process_alert(self, alert: Dict) -> List[Dict]:
        """
        Process alert and take appropriate prevention actions
        
        Args:
            alert: Alert dictionary
            
        Returns:
            List of actions taken
        """
        if not self.enabled:
            return []
        
        actions_taken = []
        
        # Determine actions based on threat and confidence
        recommended_actions = alert.get('recommended_actions', [])
        confidence = alert['confidence']
        threat_type = alert['threat_type']
        
        # Auto-block for high-confidence threats
        if confidence >= AUTO_BLOCK_THRESHOLD and 'block_ip' in recommended_actions:
            action = self.block_ip(
                ip=alert['dst_ip'],
                reason=f"{threat_type} detected",
                alert_id=alert.get('alert_id', 'N/A')
            )
            actions_taken.append(action)
        
        # Throttle for medium-confidence threats
        elif confidence >= 0.7 and 'throttle' in recommended_actions:
            action = self.throttle_ip(
                ip=alert['dst_ip'],
                rate_limit=100,  # packets per second
                reason=f"Suspicious {threat_type} activity"
            )
            actions_taken.append(action)
        
        # Isolate host for malware/ransomware
        if threat_type in ['Malware C2', 'Ransomware'] and confidence > 0.8:
            action = self.isolate_host(
                ip=alert['src_ip'],
                reason=f"{threat_type} infection detected"
            )
            actions_taken.append(action)
        
        # Log all actions
        for action in actions_taken:
            self.action_history.append(action)
        
        return actions_taken
    
    def block_ip(self, ip: str, reason: str, alert_id: str = None) -> Dict:
        """
        Block an IP address (simulated)
        
        Args:
            ip: IP address to block
            reason: Reason for blocking
            alert_id: Associated alert ID
            
        Returns:
            Action dictionary
        """
        if ip in self.blocked_ips:
            return {
                'action_type': 'block_ip',
                'target_ip': ip,
                'status': 'already_blocked',
                'timestamp': datetime.now().isoformat(),
                'message': f"IP {ip} is already blocked"
            }
        
        # Simulate firewall rule
        block_until = datetime.now() + timedelta(seconds=BLOCK_DURATION)
        
        self.blocked_ips[ip] = {
            'blocked_at': datetime.now().isoformat(),
            'block_until': block_until.isoformat(),
            'reason': reason,
            'alert_id': alert_id
        }
        
        action = {
            'action_type': 'block_ip',
            'target_ip': ip,
            'status': 'executed',
            'timestamp': datetime.now().isoformat(),
            'details': {
                'reason': reason,
                'duration': BLOCK_DURATION,
                'block_until': block_until.isoformat(),
                'alert_id': alert_id
            },
            'message': f"✓ Blocked IP {ip} for {BLOCK_DURATION}s - {reason}",
            'firewall_rule': f"iptables -A INPUT -s {ip} -j DROP  # Simulated"
        }
        
        print(f"[PREVENTION] {action['message']}")
        
        return action
    
    def throttle_ip(self, ip: str, rate_limit: int, reason: str) -> Dict:
        """
        Throttle traffic from an IP (simulated rate limiting)
        
        Args:
            ip: IP address to throttle
            rate_limit: Maximum packets per second
            reason: Reason for throttling
            
        Returns:
            Action dictionary
        """
        self.throttled_ips[ip] = {
            'started_at': datetime.now().isoformat(),
            'rate_limit': rate_limit,
            'reason': reason
        }
        
        action = {
            'action_type': 'throttle',
            'target_ip': ip,
            'status': 'executed',
            'timestamp': datetime.now().isoformat(),
            'details': {
                'rate_limit': rate_limit,
                'reason': reason
            },
            'message': f"⚠ Throttled IP {ip} to {rate_limit} pps - {reason}",
            'firewall_rule': f"tc qdisc add dev eth0 root tbf rate {rate_limit}kbit  # Simulated"
        }
        
        print(f"[PREVENTION] {action['message']}")
        
        return action
    
    def isolate_host(self, ip: str, reason: str) -> Dict:
        """
        Isolate a host from the network (simulated quarantine)
        
        Args:
            ip: Host IP to isolate
            reason: Reason for isolation
            
        Returns:
            Action dictionary
        """
        if ip in self.isolated_hosts:
            return {
                'action_type': 'isolate_host',
                'target_ip': ip,
                'status': 'already_isolated',
                'timestamp': datetime.now().isoformat(),
                'message': f"Host {ip} is already isolated"
            }
        
        self.isolated_hosts[ip] = {
            'isolated_at': datetime.now().isoformat(),
            'reason': reason
        }
        
        action = {
            'action_type': 'isolate_host',
            'target_ip': ip,
            'status': 'executed',
            'timestamp': datetime.now().isoformat(),
            'details': {
                'reason': reason,
                'isolation_type': 'network_quarantine'
            },
            'message': f"🔒 Isolated host {ip} - {reason}",
            'firewall_rule': f"iptables -A FORWARD -s {ip} -j DROP  # Simulated"
        }
        
        print(f"[PREVENTION] {action['message']}")
        
        return action
    
    def unblock_ip(self, ip: str) -> Dict:
        """Remove IP from blocklist"""
        if ip not in self.blocked_ips:
            return {'status': 'not_blocked', 'message': f"IP {ip} is not blocked"}
        
        del self.blocked_ips[ip]
        
        action = {
            'action_type': 'unblock_ip',
            'target_ip': ip,
            'status': 'executed',
            'timestamp': datetime.now().isoformat(),
            'message': f"✓ Unblocked IP {ip}"
        }
        
        self.action_history.append(action)
        print(f"[PREVENTION] {action['message']}")
        
        return action
    
    def remove_throttle(self, ip: str) -> Dict:
        """Remove throttling from IP"""
        if ip not in self.throttled_ips:
            return {'status': 'not_throttled', 'message': f"IP {ip} is not throttled"}
        
        del self.throttled_ips[ip]
        
        action = {
            'action_type': 'remove_throttle',
            'target_ip': ip,
            'status': 'executed',
            'timestamp': datetime.now().isoformat(),
            'message': f"✓ Removed throttling from IP {ip}"
        }
        
        self.action_history.append(action)
        
        return action
    
    def release_host(self, ip: str) -> Dict:
        """Release host from isolation"""
        if ip not in self.isolated_hosts:
            return {'status': 'not_isolated', 'message': f"Host {ip} is not isolated"}
        
        del self.isolated_hosts[ip]
        
        action = {
            'action_type': 'release_host',
            'target_ip': ip,
            'status': 'executed',
            'timestamp': datetime.now().isoformat(),
            'message': f"✓ Released host {ip} from isolation"
        }
        
        self.action_history.append(action)
        
        return action
    
    def get_active_blocks(self) -> List[Dict]:
        """Get list of currently blocked IPs"""
        active_blocks = []
        current_time = datetime.now()
        
        for ip, info in list(self.blocked_ips.items()):
            block_until = datetime.fromisoformat(info['block_until'])
            
            # Remove expired blocks
            if current_time > block_until:
                del self.blocked_ips[ip]
                continue
            
            active_blocks.append({
                'ip': ip,
                'blocked_at': info['blocked_at'],
                'block_until': info['block_until'],
                'reason': info['reason'],
                'time_remaining': (block_until - current_time).total_seconds()
            })
        
        return active_blocks
    
    def get_prevention_statistics(self) -> Dict:
        """Get prevention statistics"""
        action_counts = self._count_actions_by_type()
        
        return {
            'total_actions': len(self.action_history),
            'active_blocks': len(self.blocked_ips),
            'active_throttles': len(self.throttled_connections),
            'active_isolations': len(self.isolated_hosts),
            'action_breakdown': action_counts,
            'recent_actions': self.active_actions[-10:] if self.active_actions else [],  # Last 10 actions
            'enabled': self.enabled,
            'status': 'Active' if self.enabled else 'Disabled'
        }
    
    def _count_actions_by_type(self) -> Dict[str, int]:
        """Count actions by type"""
        counts = defaultdict(int)
        for action in self.action_history:
            counts[action['action_type']] += 1
        return dict(counts)
    
    def __init__(self):
        self.enabled = True
        self.blocked_ips = set()
        self.throttled_connections = {}
        self.isolated_hosts = set()
        self.action_history = []
        self.active_actions = []  # Track current active actions
    
    def clear_all_actions(self):
        """Clear all prevention actions (for demo reset)"""
        self.blocked_ips.clear()
        self.throttled_connections.clear()
        self.isolated_hosts.clear()
        self.action_history.clear()
        self.active_actions.clear()
        print("[PREventION] All prevention actions cleared")
    
    def is_ip_blocked(self, ip: str) -> bool:
        """Check if IP is currently blocked"""
        return ip in self.blocked_ips
        """Check if IP is currently throttled"""
        return ip in self.throttled_ips
    
    def is_host_isolated(self, ip: str) -> bool:
        """Check if host is currently isolated"""
        return ip in self.isolated_hosts
