"""
Train ML models for threat detection
Generates synthetic training data and trains IsolationForest + RandomForest
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.ml_detector import MLDetector
from backend.feature_extractor import FeatureExtractor
from utils.config import DATA_DIR, FEATURE_NAMES, THREAT_TYPES


class TrainingDataGenerator:
    """Generate synthetic training data for ML models"""
    
    def __init__(self):
        self.feature_names = FEATURE_NAMES
    
    def generate_normal_traffic(self, n_samples: int = 1000) -> pd.DataFrame:
        """Generate normal traffic patterns"""
        data = {
            'avg_pkt_size': np.random.normal(600, 200, n_samples),
            'std_pkt_size': np.random.normal(150, 50, n_samples),
            'min_pkt_size': np.random.uniform(40, 100, n_samples),
            'max_pkt_size': np.random.uniform(1200, 1500, n_samples),
            'flow_duration': np.random.exponential(30, n_samples),
            'pkt_count': np.random.poisson(50, n_samples),
            'bytes_sent': np.random.normal(30000, 10000, n_samples),
            'bytes_received': np.random.normal(35000, 12000, n_samples),
            'upload_download_ratio': np.random.normal(0.85, 0.3, n_samples),
            'avg_inter_arrival_time': np.random.exponential(0.5, n_samples),
            'std_inter_arrival_time': np.random.exponential(0.3, n_samples),
            'forward_pkt_count': np.random.poisson(25, n_samples),
            'backward_pkt_count': np.random.poisson(25, n_samples),
            'direction_ratio': np.random.normal(1.0, 0.2, n_samples),
            'unique_ports': np.full(n_samples, 2)
        }
        
        df = pd.DataFrame(data)
        df['label'] = 0  # Normal
        return df
    
    def generate_malware_c2_traffic(self, n_samples: int = 200) -> pd.DataFrame:
        """Generate malware C2 beaconing patterns"""
        data = {
            'avg_pkt_size': np.random.normal(100, 30, n_samples),  # Small packets
            'std_pkt_size': np.random.normal(20, 10, n_samples),  # Low variance
            'min_pkt_size': np.random.uniform(50, 80, n_samples),
            'max_pkt_size': np.random.uniform(150, 250, n_samples),
            'flow_duration': np.random.uniform(60, 300, n_samples),  # Long duration
            'pkt_count': np.random.poisson(30, n_samples),
            'bytes_sent': np.random.normal(3000, 1000, n_samples),  # Low bytes
            'bytes_received': np.random.normal(3500, 1200, n_samples),
            'upload_download_ratio': np.random.normal(0.9, 0.1, n_samples),
            'avg_inter_arrival_time': np.random.normal(5.0, 0.5, n_samples),  # Regular intervals
            'std_inter_arrival_time': np.random.normal(0.05, 0.02, n_samples),  # Very consistent
            'forward_pkt_count': np.random.poisson(15, n_samples),
            'backward_pkt_count': np.random.poisson(15, n_samples),
            'direction_ratio': np.random.normal(1.0, 0.1, n_samples),
            'unique_ports': np.full(n_samples, 2)
        }
        
        df = pd.DataFrame(data)
        df['label'] = 1  # Malware C2
        return df
    
    def generate_exfiltration_traffic(self, n_samples: int = 200) -> pd.DataFrame:
        """Generate data exfiltration patterns"""
        data = {
            'avg_pkt_size': np.random.normal(1000, 200, n_samples),  # Large packets
            'std_pkt_size': np.random.normal(200, 50, n_samples),
            'min_pkt_size': np.random.uniform(500, 800, n_samples),
            'max_pkt_size': np.random.uniform(1400, 1500, n_samples),
            'flow_duration': np.random.uniform(10, 60, n_samples),
            'pkt_count': np.random.poisson(100, n_samples),  # Many packets
            'bytes_sent': np.random.normal(100000, 30000, n_samples),  # High upload
            'bytes_received': np.random.normal(5000, 2000, n_samples),  # Low download
            'upload_download_ratio': np.random.uniform(10, 30, n_samples),  # High ratio
            'avg_inter_arrival_time': np.random.exponential(0.1, n_samples),  # Rapid
            'std_inter_arrival_time': np.random.exponential(0.05, n_samples),
            'forward_pkt_count': np.random.poisson(80, n_samples),  # Mostly outbound
            'backward_pkt_count': np.random.poisson(20, n_samples),
            'direction_ratio': np.random.uniform(3, 6, n_samples),  # Skewed outbound
            'unique_ports': np.full(n_samples, 2)
        }
        
        df = pd.DataFrame(data)
        df['label'] = 2  # Data Exfiltration
        return df
    
    def generate_ransomware_traffic(self, n_samples: int = 200) -> pd.DataFrame:
        """Generate ransomware patterns"""
        data = {
            'avg_pkt_size': np.random.normal(500, 150, n_samples),
            'std_pkt_size': np.random.normal(100, 30, n_samples),
            'min_pkt_size': np.random.uniform(200, 400, n_samples),
            'max_pkt_size': np.random.uniform(800, 1200, n_samples),
            'flow_duration': np.random.uniform(5, 20, n_samples),  # Short bursts
            'pkt_count': np.random.poisson(80, n_samples),  # Many packets
            'bytes_sent': np.random.normal(40000, 15000, n_samples),
            'bytes_received': np.random.normal(35000, 12000, n_samples),
            'upload_download_ratio': np.random.normal(1.2, 0.3, n_samples),
            'avg_inter_arrival_time': np.random.exponential(0.05, n_samples),  # Very rapid
            'std_inter_arrival_time': np.random.exponential(0.02, n_samples),
            'forward_pkt_count': np.random.poisson(40, n_samples),
            'backward_pkt_count': np.random.poisson(40, n_samples),
            'direction_ratio': np.random.normal(1.0, 0.2, n_samples),
            'unique_ports': np.full(n_samples, 2)
        }
        
        df = pd.DataFrame(data)
        df['label'] = 3  # Ransomware
        return df
    
    def generate_complete_dataset(self) -> pd.DataFrame:
        """Generate complete training dataset"""
        print("[*] Generating training dataset...")
        
        # Generate each class
        normal = self.generate_normal_traffic(n_samples=2000)
        malware_c2 = self.generate_malware_c2_traffic(n_samples=400)
        exfiltration = self.generate_exfiltration_traffic(n_samples=400)
        ransomware = self.generate_ransomware_traffic(n_samples=400)
        
        # Combine
        df = pd.concat([normal, malware_c2, exfiltration, ransomware], ignore_index=True)
        
        # Shuffle
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)
        
        print(f"[+] Generated {len(df)} samples")
        print(f"    Normal: {len(normal)}")
        print(f"    Malware C2: {len(malware_c2)}")
        print(f"    Exfiltration: {len(exfiltration)}")
        print(f"    Ransomware: {len(ransomware)}")
        
        return df


def train_models():
    """Train and save ML models"""
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║         SentinelTLS Model Training                        ║
    ║  Training ML Models for Threat Detection                  ║
    ╚═══════════════════════════════════════════════════════════╝
    """)
    
    # Generate training data
    generator = TrainingDataGenerator()
    df = generator.generate_complete_dataset()
    
    # Save training data
    training_data_path = DATA_DIR / "training_data.csv"
    df.to_csv(training_data_path, index=False)
    print(f"[+] Saved training data to {training_data_path}")
    
    # Split features and labels
    X = df[FEATURE_NAMES]
    y = df['label']
    
    # Split train/test
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"\n[*] Training set: {len(X_train)} samples")
    print(f"[*] Test set: {len(X_test)} samples")
    
    # Initialize detector
    detector = MLDetector()
    
    # Train anomaly detector (on normal traffic only)
    print("\n" + "="*60)
    X_normal = X_train[y_train == 0]
    detector.train_anomaly_detector(X_normal)
    
    # Train threat classifier (on all data)
    print("\n" + "="*60)
    detector.train_threat_classifier(X_train, y_train)
    
    # Evaluate on test set
    print("\n" + "="*60)
    print("[*] Evaluating on test set...")
    
    y_pred = []
    for i in range(len(X_test)):
        features = X_test.iloc[i].values
        result = detector.analyze_flow(features)
        
        # Map threat type back to label
        threat_type = result['threat_type']
        label_map = {v: k for k, v in THREAT_TYPES.items()}
        pred_label = label_map.get(threat_type, 4)
        y_pred.append(pred_label)
    
    # Classification report
    print("\n[+] Classification Report:")
    print(classification_report(y_test, y_pred, target_names=list(THREAT_TYPES.values())[:4]))
    
    # Confusion matrix
    print("\n[+] Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(cm)
    
    # Feature importance
    print("\n[+] Top 10 Most Important Features:")
    importance = detector.get_feature_importance()
    for i, (feature, score) in enumerate(list(importance.items())[:10], 1):
        print(f"    {i}. {feature}: {score:.4f}")
    
    # Save models
    print("\n" + "="*60)
    detector.save_models()
    
    print("\n[+] Model training complete!")
    print(f"[+] Models saved to: {detector.anomaly_model}")
    
    return detector


if __name__ == "__main__":
    train_models()
