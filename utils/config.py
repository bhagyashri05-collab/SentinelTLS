"""
Configuration settings for SentinelTLS
"""

import os
from pathlib import Path

# Project Paths
BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
PCAP_DIR = DATA_DIR / "pcaps"

# Create directories if they don't exist
DATA_DIR.mkdir(exist_ok=True)
MODELS_DIR.mkdir(exist_ok=True)
PCAP_DIR.mkdir(exist_ok=True)

# API Configuration
API_HOST = "0.0.0.0"
API_PORT = 8000
API_RELOAD = True

# Dashboard Configuration
DASHBOARD_PORT = 8501
DASHBOARD_REFRESH_INTERVAL = 2  # seconds

# Traffic Capture Configuration
CAPTURE_INTERFACE = "Wi-Fi"  # Change to your network interface
CAPTURE_FILTER = "tcp or udp"  # BPF filter
CAPTURE_TIMEOUT = 10  # seconds

# Feature Extraction Configuration
FLOW_TIMEOUT = 60  # seconds - flows older than this are considered complete
MIN_PACKETS_PER_FLOW = 5  # minimum packets to analyze a flow

# ML Model Configuration
ANOMALY_CONTAMINATION = 0.1  # expected proportion of outliers
ANOMALY_THRESHOLD = 0.6  # anomaly score threshold (0-1)
CLASSIFICATION_THRESHOLD = 0.7  # confidence threshold for classification

# Threat Classification
THREAT_TYPES = {
    0: "Normal",
    1: "Malware C2",
    2: "Data Exfiltration", 
    3: "Ransomware",
    4: "Unknown Anomaly"
}

THREAT_COLORS = {
    "Normal": "#00FF00",
    "Malware C2": "#FF6B6B",
    "Data Exfiltration": "#FF8C00",
    "Ransomware": "#DC143C",
    "Unknown Anomaly": "#FFD700"
}

# Alert Configuration
ALERT_LEVELS = {
    "low": (0.0, 0.4),
    "medium": (0.4, 0.7),
    "high": (0.7, 0.9),
    "critical": (0.9, 1.0)
}

# Prevention Configuration
PREVENTION_ENABLED = True
AUTO_BLOCK_THRESHOLD = 0.9  # auto-block if confidence > 90%
BLOCK_DURATION = 3600  # seconds (1 hour)

PREVENTION_ACTIONS = {
    "block_ip": "Block malicious IP address",
    "throttle": "Rate-limit suspicious traffic",
    "isolate_host": "Quarantine infected host",
    "alert_soc": "Notify security team"
}

# LLM Configuration - Using Enhanced Fallback (No External Dependencies)
LLM_PROVIDER = "fallback"  # "ollama", "groq", or "fallback" for rule-based
OLLAMA_MODEL = "llama3.2"
OLLAMA_HOST = "http://localhost:11434"

# Groq API (optional - requires API key)
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL = "llama-3.1-8b-instant"

# Enhanced fallback mode (always available, no setup required)
USE_ENHANCED_FALLBACK = True

# Database Configuration
DB_PATH = DATA_DIR / "alerts.db"

# Logging Configuration
LOG_LEVEL = "INFO"
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

# Traffic Simulator Configuration
SIMULATOR_NORMAL_RATE = 10  # packets per second
SIMULATOR_MALWARE_RATE = 5  # packets per second
SIMULATOR_EXFIL_BURST = 100  # packets in burst

# Feature Names (for ML models)
FEATURE_NAMES = [
    "avg_pkt_size",
    "std_pkt_size",
    "min_pkt_size",
    "max_pkt_size",
    "flow_duration",
    "pkt_count",
    "bytes_sent",
    "bytes_received",
    "upload_download_ratio",
    "avg_inter_arrival_time",
    "std_inter_arrival_time",
    "forward_pkt_count",
    "backward_pkt_count",
    "direction_ratio",
    "unique_ports"
]

# Demo Mode
DEMO_MODE = True  # Use simulated traffic for demo
DEMO_DATA_PATH = DATA_DIR / "training_data.csv"
