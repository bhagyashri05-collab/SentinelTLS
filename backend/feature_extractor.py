"""
Feature extraction for ML models
Converts flow metadata into feature vectors
"""

import numpy as np
import pandas as pd
from typing import Dict, List
from utils.config import FEATURE_NAMES


class FeatureExtractor:
    """Extract ML-ready features from flow metadata"""
    
    def __init__(self):
        self.feature_names = FEATURE_NAMES
    
    def extract_features(self, flow_data: Dict) -> np.ndarray:
        """
        Extract feature vector from single flow
        
        Args:
            flow_data: Dictionary containing flow metadata
            
        Returns:
            numpy array of features
        """
        features = []
        
        # Packet size statistics
        features.append(flow_data.get('avg_pkt_size', 0))
        features.append(flow_data.get('std_pkt_size', 0))
        features.append(flow_data.get('min_pkt_size', 0))
        features.append(flow_data.get('max_pkt_size', 0))
        
        # Flow duration
        features.append(flow_data.get('duration', 0))
        
        # Packet count
        features.append(flow_data.get('packet_count', 0))
        
        # Bytes sent/received
        features.append(flow_data.get('forward_bytes', 0))
        features.append(flow_data.get('backward_bytes', 0))
        
        # Upload/download ratio
        upload_download_ratio = self._calculate_ratio(
            flow_data.get('forward_bytes', 0),
            flow_data.get('backward_bytes', 0)
        )
        features.append(upload_download_ratio)
        
        # Inter-arrival time statistics
        features.append(flow_data.get('avg_inter_arrival_time', 0))
        features.append(flow_data.get('std_inter_arrival_time', 0))
        
        # Direction statistics
        features.append(flow_data.get('forward_pkt_count', 0))
        features.append(flow_data.get('backward_pkt_count', 0))
        
        # Direction ratio
        direction_ratio = self._calculate_ratio(
            flow_data.get('forward_pkt_count', 0),
            flow_data.get('backward_pkt_count', 0)
        )
        features.append(direction_ratio)
        
        # Unique ports (for this flow, always 2)
        features.append(2)
        
        return np.array(features, dtype=np.float64)
    
    def extract_batch_features(self, flows_data: List[Dict]) -> pd.DataFrame:
        """
        Extract features from multiple flows
        
        Args:
            flows_data: List of flow dictionaries
            
        Returns:
            DataFrame with features
        """
        feature_vectors = []
        
        for flow in flows_data:
            features = self.extract_features(flow)
            feature_vectors.append(features)
        
        df = pd.DataFrame(feature_vectors, columns=self.feature_names)
        
        # Handle NaN and inf values
        df = df.replace([np.inf, -np.inf], 0)
        df = df.fillna(0)
        
        return df
    
    def _calculate_ratio(self, numerator: float, denominator: float) -> float:
        """Calculate ratio with zero-division handling"""
        if denominator == 0:
            return 0.0
        return numerator / denominator
    
    def get_feature_importance_dict(self, feature_values: np.ndarray) -> Dict[str, float]:
        """
        Create dictionary of feature names and values
        
        Args:
            feature_values: numpy array of feature values
            
        Returns:
            Dictionary mapping feature names to values
        """
        return dict(zip(self.feature_names, feature_values))
    
    def detect_anomaly_indicators(self, flow_data: Dict) -> List[str]:
        """
        Detect specific anomaly indicators in flow
        
        Args:
            flow_data: Flow metadata dictionary
            
        Returns:
            List of detected anomaly indicators
        """
        indicators = []
        
        # Check for beaconing pattern (regular intervals)
        if flow_data.get('std_inter_arrival_time', 0) < 0.1:
            if flow_data.get('packet_count', 0) > 10:
                indicators.append("Regular beaconing pattern detected")
        
        # Check for data exfiltration (high upload ratio)
        upload_ratio = self._calculate_ratio(
            flow_data.get('forward_bytes', 0),
            flow_data.get('backward_bytes', 0)
        )
        if upload_ratio > 5.0:
            indicators.append("High upload/download ratio (possible exfiltration)")
        
        # Check for small packet sizes (C2 communication)
        if flow_data.get('avg_pkt_size', 0) < 100:
            if flow_data.get('packet_count', 0) > 20:
                indicators.append("Small packet sizes with high frequency")
        
        # Check for long duration with few packets (suspicious)
        if flow_data.get('duration', 0) > 60:
            if flow_data.get('packet_count', 0) < 10:
                indicators.append("Long-lived connection with minimal activity")
        
        # Check for burst activity
        if flow_data.get('packet_count', 0) > 100:
            if flow_data.get('duration', 0) < 5:
                indicators.append("Burst activity (rapid packet transmission)")
        
        # Check for unusual ports
        dst_port = flow_data.get('dst_port', 0)
        if dst_port not in [80, 443, 53, 22, 21, 25]:
            if dst_port > 1024:
                indicators.append(f"Non-standard destination port: {dst_port}")
        
        return indicators
    
    def calculate_threat_score(self, flow_data: Dict, anomaly_score: float) -> float:
        """
        Calculate overall threat score combining anomaly score and indicators
        
        Args:
            flow_data: Flow metadata
            anomaly_score: ML model anomaly score (0-1)
            
        Returns:
            Combined threat score (0-1)
        """
        indicators = self.detect_anomaly_indicators(flow_data)
        
        # Base score from ML model
        threat_score = anomaly_score
        
        # Boost score based on number of indicators
        indicator_boost = min(len(indicators) * 0.1, 0.3)
        threat_score = min(threat_score + indicator_boost, 1.0)
        
        return threat_score
