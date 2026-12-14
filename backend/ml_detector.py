"""
Machine Learning models for anomaly detection and threat classification
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import joblib
from pathlib import Path
from typing import Tuple, Optional
from utils.config import (
    MODELS_DIR, ANOMALY_CONTAMINATION, ANOMALY_THRESHOLD,
    CLASSIFICATION_THRESHOLD, THREAT_TYPES
)


class MLDetector:
    """Machine Learning detection engine"""
    
    def __init__(self):
        self.anomaly_model = None
        self.classifier_model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        
        # Try to load pre-trained models
        self.load_models()
    
    def train_anomaly_detector(self, X_train: pd.DataFrame):
        """
        Train IsolationForest for anomaly detection
        
        Args:
            X_train: Training features (normal traffic only)
        """
        print("[*] Training anomaly detector (IsolationForest)...")
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X_train)
        
        # Train IsolationForest
        self.anomaly_model = IsolationForest(
            contamination=ANOMALY_CONTAMINATION,
            random_state=42,
            n_estimators=100,
            max_samples='auto',
            n_jobs=-1
        )
        
        self.anomaly_model.fit(X_scaled)
        print("[+] Anomaly detector trained successfully")
    
    def train_threat_classifier(self, X_train: pd.DataFrame, y_train: pd.Series):
        """
        Train RandomForest for threat type classification
        
        Args:
            X_train: Training features
            y_train: Labels (0=Normal, 1=Malware C2, 2=Exfiltration, 3=Ransomware, 4=Anomaly)
        """
        print("[*] Training threat classifier (RandomForest)...")
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X_train)
        
        # Train RandomForest
        self.classifier_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=15,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
            class_weight='balanced'  # Handle class imbalance
        )
        
        self.classifier_model.fit(X_scaled, y_train)
        
        # Calculate accuracy
        train_accuracy = self.classifier_model.score(X_scaled, y_train)
        print(f"[+] Threat classifier trained | Accuracy: {train_accuracy:.2%}")
        
        self.is_trained = True
    
    def detect_anomaly(self, features: np.ndarray) -> Tuple[bool, float]:
        """
        Detect if flow is anomalous
        
        Args:
            features: Feature vector
            
        Returns:
            Tuple of (is_anomaly, anomaly_score)
        """
        if self.anomaly_model is None:
            return False, 0.0
        
        # Reshape if single sample
        if features.ndim == 1:
            features = features.reshape(1, -1)
        
        # Scale features
        features_scaled = self.scaler.transform(features)
        
        # Get anomaly score (lower = more anomalous)
        anomaly_scores = self.anomaly_model.decision_function(features_scaled)
        
        # Convert to 0-1 scale (higher = more anomalous)
        # Normalize using typical range [-0.5, 0.5]
        normalized_scores = 1 - (anomaly_scores + 0.5)
        normalized_scores = np.clip(normalized_scores, 0, 1)
        
        # Predict anomaly
        predictions = self.anomaly_model.predict(features_scaled)
        is_anomaly = predictions[0] == -1
        
        return is_anomaly, float(normalized_scores[0])
    
    def classify_threat(self, features: np.ndarray) -> Tuple[str, float, np.ndarray]:
        """
        Classify threat type
        
        Args:
            features: Feature vector
            
        Returns:
            Tuple of (threat_type, confidence, probabilities)
        """
        if self.classifier_model is None:
            return "Unknown Anomaly", 0.0, np.array([])
        
        # Reshape if single sample
        if features.ndim == 1:
            features = features.reshape(1, -1)
        
        # Scale features
        features_scaled = self.scaler.transform(features)
        
        # Predict threat type
        prediction = self.classifier_model.predict(features_scaled)[0]
        probabilities = self.classifier_model.predict_proba(features_scaled)[0]
        
        threat_type = THREAT_TYPES.get(prediction, "Unknown")
        confidence = float(probabilities[prediction])
        
        return threat_type, confidence, probabilities
    
    def analyze_flow(self, features: np.ndarray) -> dict:
        """
        Complete analysis of a flow
        
        Args:
            features: Feature vector
            
        Returns:
            Dictionary with analysis results
        """
        # Anomaly detection
        is_anomaly, anomaly_score = self.detect_anomaly(features)
        
        # Threat classification
        threat_type, confidence, probabilities = self.classify_threat(features)
        
        # Determine final classification
        if not is_anomaly and anomaly_score < ANOMALY_THRESHOLD:
            final_threat = "Normal"
            final_confidence = 1 - anomaly_score
        else:
            final_threat = threat_type
            final_confidence = confidence
        
        return {
            'is_anomaly': is_anomaly,
            'anomaly_score': anomaly_score,
            'threat_type': final_threat,
            'confidence': final_confidence,
            'probabilities': {
                THREAT_TYPES[i]: float(prob) 
                for i, prob in enumerate(probabilities)
            } if len(probabilities) > 0 else {},
            'risk_level': self._calculate_risk_level(anomaly_score, final_confidence)
        }
    
    def _calculate_risk_level(self, anomaly_score: float, confidence: float) -> str:
        """Calculate risk level based on scores"""
        combined_score = (anomaly_score + confidence) / 2
        
        if combined_score < 0.4:
            return "Low"
        elif combined_score < 0.7:
            return "Medium"
        elif combined_score < 0.9:
            return "High"
        else:
            return "Critical"
    
    def save_models(self):
        """Save trained models to disk"""
        if self.anomaly_model is not None:
            anomaly_path = MODELS_DIR / "anomaly_detector.pkl"
            joblib.dump(self.anomaly_model, anomaly_path)
            print(f"[+] Saved anomaly detector to {anomaly_path}")
        
        if self.classifier_model is not None:
            classifier_path = MODELS_DIR / "threat_classifier.pkl"
            joblib.dump(self.classifier_model, classifier_path)
            print(f"[+] Saved threat classifier to {classifier_path}")
        
        # Save scaler
        scaler_path = MODELS_DIR / "scaler.pkl"
        joblib.dump(self.scaler, scaler_path)
        print(f"[+] Saved scaler to {scaler_path}")
    
    def load_models(self) -> bool:
        """Load pre-trained models from disk"""
        try:
            anomaly_path = MODELS_DIR / "anomaly_detector.pkl"
            classifier_path = MODELS_DIR / "threat_classifier.pkl"
            scaler_path = MODELS_DIR / "scaler.pkl"
            
            if anomaly_path.exists() and classifier_path.exists() and scaler_path.exists():
                self.anomaly_model = joblib.load(anomaly_path)
                self.classifier_model = joblib.load(classifier_path)
                self.scaler = joblib.load(scaler_path)
                self.is_trained = True
                print("[+] Loaded pre-trained models successfully")
                return True
            else:
                print("[!] No pre-trained models found")
                return False
                
        except Exception as e:
            print(f"[!] Error loading models: {e}")
            return False
    
    def get_feature_importance(self) -> dict:
        """Get feature importance from classifier"""
        if self.classifier_model is None:
            return {}
        
        from utils.config import FEATURE_NAMES
        importances = self.classifier_model.feature_importances_
        
        return dict(sorted(
            zip(FEATURE_NAMES, importances),
            key=lambda x: x[1],
            reverse=True
        ))
