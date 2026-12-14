"""
SentinelTLS System Launcher
Starts all components: API server, Dashboard, and optional traffic simulator
"""

import subprocess
import sys
import time
import os
from pathlib import Path

def print_banner():
    """Print startup banner"""
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║           🛡️  SentinelTLS System Launcher  🛡️                ║
    ║                                                               ║
    ║     Real-Time Encrypted Traffic Threat Detection System      ║
    ║         Detect. Explain. Prevent — Without Decryption        ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)

def check_dependencies():
    """Check if required packages are installed"""
    print("[*] Checking dependencies...")
    
    required_packages = [
        'fastapi', 'uvicorn', 'streamlit', 'pandas', 'numpy',
        'scikit-learn', 'plotly', 'scapy', 'requests'
    ]
    
    missing = []
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing.append(package)
    
    if missing:
        print(f"[!] Missing packages: {', '.join(missing)}")
        print("[*] Installing missing packages...")
        subprocess.run([sys.executable, "-m", "pip", "install"] + missing)
    else:
        print("[+] All dependencies installed")

def check_models():
    """Check if ML models are trained"""
    models_dir = Path(__file__).parent / "models"
    anomaly_model = models_dir / "anomaly_detector.pkl"
    classifier_model = models_dir / "threat_classifier.pkl"
    
    if not (anomaly_model.exists() and classifier_model.exists()):
        print("\n[!] ML models not found. Training models...")
        print("[*] This will take a few minutes...")
        
        train_script = Path(__file__).parent / "utils" / "train_models.py"
        subprocess.run([sys.executable, str(train_script)])
        
        print("[+] Model training complete")
    else:
        print("[+] ML models found")

def start_api_server():
    """Start FastAPI backend server"""
    print("\n[*] Starting API server...")
    api_script = Path(__file__).parent / "backend" / "api.py"
    
    # Start in new process
    process = subprocess.Popen(
        [sys.executable, str(api_script)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    
    # Wait for server to start
    time.sleep(3)
    
    if process.poll() is None:
        print("[+] API server started on http://localhost:8000")
        return process
    else:
        print("[!] Failed to start API server")
        return None

def start_dashboard():
    """Start Streamlit dashboard"""
    print("\n[*] Starting dashboard...")
    dashboard_script = Path(__file__).parent / "frontend" / "dashboard.py"
    
    # Start streamlit
    process = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", str(dashboard_script), 
         "--server.headless", "true"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    
    time.sleep(3)
    
    if process.poll() is None:
        print("[+] Dashboard started on http://localhost:8501")
        return process
    else:
        print("[!] Failed to start dashboard")
        return None

def main():
    """Main launcher"""
    print_banner()
    
    # Check dependencies
    check_dependencies()
    
    # Check models
    check_models()
    
    # Start components
    print("\n" + "="*60)
    print("Starting SentinelTLS components...")
    print("="*60)
    
    api_process = start_api_server()
    
    if not api_process:
        print("[!] Cannot start system without API server")
        sys.exit(1)
    
    dashboard_process = start_dashboard()
    
    if not dashboard_process:
        print("[!] Dashboard failed to start, but API is running")
    
    # Print access information
    print("\n" + "="*60)
    print("✅ SentinelTLS is now running!")
    print("="*60)
    print("\n📍 Access Points:")
    print("   Dashboard:  http://localhost:8501")
    print("   API Server: http://localhost:8000")
    print("   API Docs:   http://localhost:8000/docs")
    
    print("\n📚 Quick Start:")
    print("   1. Open dashboard in browser: http://localhost:8501")
    print("   2. Go to Settings tab")
    print("   3. Upload a PCAP file or generate demo traffic")
    print("   4. View threats in Live Monitoring tab")
    
    print("\n🎯 Demo Traffic:")
    print("   Generate demo traffic:")
    print("   python utils/traffic_simulator.py --mode mixed --duration 60")
    
    print("\n⚠️  Press Ctrl+C to stop all services")
    print("="*60 + "\n")
    
    try:
        # Keep running
        while True:
            time.sleep(1)
            
            # Check if processes are still running
            if api_process.poll() is not None:
                print("\n[!] API server stopped unexpectedly")
                break
            
            if dashboard_process and dashboard_process.poll() is not None:
                print("\n[!] Dashboard stopped unexpectedly")
                # Dashboard can restart, so don't break
    
    except KeyboardInterrupt:
        print("\n\n[*] Shutting down SentinelTLS...")
        
        if api_process:
            api_process.terminate()
            print("[+] API server stopped")
        
        if dashboard_process:
            dashboard_process.terminate()
            print("[+] Dashboard stopped")
        
        print("\n[+] SentinelTLS shutdown complete")

if __name__ == "__main__":
    main()
