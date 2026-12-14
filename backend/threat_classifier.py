"""
Threat classification and alert generation
"""

from typing import Dict, List
from datetime import datetime
from utils.config import THREAT_TYPES, THREAT_COLORS, ALERT_LEVELS


class ThreatClassifier:
    """Classify and categorize detected threats"""
    
    def __init__(self):
        self.threat_types = THREAT_TYPES
        self.threat_colors = THREAT_COLORS
        self.alert_levels = ALERT_LEVELS
    
    def classify_threat_type(self, flow_data: Dict, ml_result: Dict) -> str:
        """
        Determine specific threat type based on flow characteristics
        
        Args:
            flow_data: Flow metadata
            ml_result: ML model analysis results
            
        Returns:
            Threat type string
        """
        # If ML model is confident, use its classification
        if ml_result['confidence'] > 0.8:
            return ml_result['threat_type']
        
        # Otherwise, use heuristics
        threat_type = self._heuristic_classification(flow_data, ml_result)
        
        return threat_type
    
    def _heuristic_classification(self, flow_data: Dict, ml_result: Dict) -> str:
        """Heuristic-based threat classification"""
        
        # Extract key metrics
        avg_pkt_size = flow_data.get('avg_pkt_size', 0)
        std_inter_arrival = flow_data.get('std_inter_arrival_time', 0)
        packet_count = flow_data.get('packet_count', 0)
        duration = flow_data.get('duration', 0)
        upload_ratio = flow_data.get('forward_bytes', 0) / max(flow_data.get('backward_bytes', 1), 1)
        
        # Malware C2 indicators
        if std_inter_arrival < 0.1 and packet_count > 10 and avg_pkt_size < 200:
            return "Malware C2"
        
        # Data exfiltration indicators
        if upload_ratio > 5.0 and flow_data.get('forward_bytes', 0) > 10000:
            return "Data Exfiltration"
        
        # Ransomware indicators
        if packet_count > 50 and duration < 10 and avg_pkt_size > 500:
            return "Ransomware"
        
        # Default to ML classification or Unknown Anomaly
        if ml_result['is_anomaly']:
            return ml_result.get('threat_type', 'Unknown Anomaly')
        
        return "Normal"
    
    def generate_alert(self, flow_data: Dict, ml_result: Dict) -> Dict:
        """
        Generate comprehensive alert
        
        Args:
            flow_data: Flow metadata
            ml_result: ML analysis results
            
        Returns:
            Alert dictionary
        """
        threat_type = self.classify_threat_type(flow_data, ml_result)
        confidence = ml_result['confidence']
        anomaly_score = ml_result['anomaly_score']
        
        # Determine alert level
        alert_level = self._get_alert_level(confidence)
        
        # Create alert
        alert = {
            'timestamp': datetime.now().isoformat(),
            'alert_id': self._generate_alert_id(flow_data),
            'threat_type': threat_type,
            'confidence': confidence,
            'anomaly_score': anomaly_score,
            'risk_level': ml_result['risk_level'],
            'alert_level': alert_level,
            'src_ip': flow_data['src_ip'],
            'dst_ip': flow_data['dst_ip'],
            'src_port': flow_data.get('src_port', 0),
            'dst_port': flow_data.get('dst_port', 0),
            'protocol': flow_data.get('protocol', 0),
            'flow_metadata': {
                'duration': flow_data.get('duration', 0),
                'packet_count': flow_data.get('packet_count', 0),
                'total_bytes': flow_data.get('total_bytes', 0),
                'avg_pkt_size': flow_data.get('avg_pkt_size', 0),
                'upload_download_ratio': flow_data.get('forward_bytes', 0) / max(flow_data.get('backward_bytes', 1), 1)
            },
            'indicators': self._get_threat_indicators(flow_data, threat_type),
            'recommended_actions': self._get_recommended_actions(threat_type, confidence),
            'color': THREAT_COLORS.get(threat_type, '#FFFFFF')
        }
        
        return alert
    
    def _get_alert_level(self, confidence: float) -> str:
        """Determine alert level based on confidence"""
        for level, (min_conf, max_conf) in self.alert_levels.items():
            if min_conf <= confidence < max_conf:
                return level
        return "critical"
    
    def _generate_alert_id(self, flow_data: Dict) -> str:
        """Generate unique alert ID"""
        timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
        src_ip = flow_data['src_ip'].replace('.', '')
        dst_ip = flow_data['dst_ip'].replace('.', '')
        return f"ALERT-{timestamp}-{src_ip[:4]}{dst_ip[:4]}"
    
    def _get_threat_indicators(self, flow_data: Dict, threat_type: str) -> List[str]:
        """Get specific indicators for threat type"""
        indicators = []
        
        if threat_type == "Malware C2":
            indicators.extend([
                "Regular beaconing pattern detected",
                "Small packet sizes with consistent timing",
                f"Average packet size: {flow_data.get('avg_pkt_size', 0):.0f} bytes"
            ])
        
        elif threat_type == "Data Exfiltration":
            upload_ratio = flow_data.get('forward_bytes', 0) / max(flow_data.get('backward_bytes', 1), 1)
            indicators.extend([
                "High upload/download ratio",
                f"Upload ratio: {upload_ratio:.2f}x",
                f"Total uploaded: {flow_data.get('forward_bytes', 0)} bytes"
            ])
        
        elif threat_type == "Ransomware":
            indicators.extend([
                "Rapid connection attempts",
                "Burst activity pattern",
                f"Packets in {flow_data.get('duration', 0):.1f}s: {flow_data.get('packet_count', 0)}"
            ])
        
        elif threat_type == "Unknown Anomaly":
            indicators.extend([
                "Statistical anomaly detected",
                "Unusual traffic pattern",
                f"Anomaly confidence: {flow_data.get('anomaly_score', 0):.2%}"
            ])
        
        return indicators
    
    def _get_recommended_actions(self, threat_type: str, confidence: float) -> List[str]:
        """Get recommended prevention actions"""
        actions = []
        
        if confidence > 0.9:
            actions.append("block_ip")
        elif confidence > 0.7:
            actions.append("throttle")
        
        if threat_type in ["Malware C2", "Ransomware"]:
            actions.append("isolate_host")
        
        if threat_type == "Data Exfiltration":
            actions.append("alert_soc")
        
        if not actions:
            actions.append("monitor")
        
        return actions
    
    def get_threat_summary(self, alerts: List[Dict]) -> Dict:
        """
        Generate summary statistics from alerts
        
        Args:
            alerts: List of alert dictionaries
            
        Returns:
            Summary statistics
        """
        if not alerts:
            return {
                'total_alerts': 0,
                'by_type': {},
                'by_level': {},
                'avg_confidence': 0.0
            }
        
        # Count by type
        by_type = {}
        for alert in alerts:
            threat_type = alert['threat_type']
            by_type[threat_type] = by_type.get(threat_type, 0) + 1
        
        # Count by level
        by_level = {}
        for alert in alerts:
            level = alert['alert_level']
            by_level[level] = by_level.get(level, 0) + 1
        
        # Average confidence
        avg_confidence = sum(a['confidence'] for a in alerts) / len(alerts)
        
        return {
            'total_alerts': len(alerts),
            'by_type': by_type,
            'by_level': by_level,
            'avg_confidence': avg_confidence,
            'critical_alerts': by_level.get('critical', 0),
            'high_alerts': by_level.get('high', 0)
        }
