"""
Fast Flask-based Dashboard for SentinelTLS
Lightweight and responsive alternative to Streamlit
"""

from flask import Flask, render_template, jsonify, request
import requests
from datetime import datetime
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from utils.config import API_PORT

app = Flask(__name__)
API_URL = f"http://localhost:{API_PORT}"

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/api/health')
def health():
    """Proxy health check"""
    try:
        response = requests.get(f"{API_URL}/health", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"status": "error", "message": "API not available"}), 503

@app.route('/api/statistics')
def statistics():
    """Get system statistics"""
    try:
        response = requests.get(f"{API_URL}/statistics", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to fetch statistics"}), 500

@app.route('/api/alerts')
def alerts():
    """Get recent alerts"""
    limit = request.args.get('limit', 50, type=int)
    try:
        response = requests.get(f"{API_URL}/alerts?limit={limit}", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to fetch alerts"}), 500

@app.route('/api/flows')
def flows():
    """Get active flows"""
    try:
        response = requests.get(f"{API_URL}/flows", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to fetch flows"}), 500

@app.route('/api/prevention')
def prevention_status():
    """Get prevention status"""
    try:
        response = requests.get(f"{API_URL}/prevention", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to fetch prevention status"}), 500

@app.route('/api/prevention/detailed')
def prevention_detailed():
    """Get detailed prevention actions"""
    try:
        response = requests.get(f"{API_URL}/prevention/detailed", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to fetch detailed prevention"}), 500

@app.route('/api/prevention/unblock/<ip>', methods=['POST'])
def unblock_ip(ip):
    """Unblock an IP address"""
    try:
        response = requests.post(f"{API_URL}/prevention/unblock/{ip}", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": f"Failed to unblock IP {ip}"}), 500

@app.route('/api/prevention/unisolate/<ip>', methods=['POST'])
def unisolate_host(ip):
    """Unisolate a host"""
    try:
        response = requests.post(f"{API_URL}/prevention/unisolate/{ip}", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": f"Failed to unisolate host {ip}"}), 500

@app.route('/api/llm/status')
def llm_status():
    """Get LLM status"""
    try:
        response = requests.get(f"{API_URL}/llm/status", timeout=5)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to fetch LLM status"}), 500

@app.route('/api/ai/network-summary')
def ai_network_summary():
    """Get AI-powered human-readable network summary"""
    try:
        response = requests.get(f"{API_URL}/ai/network-summary", timeout=10)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to fetch AI summary"}), 500

@app.route('/api/alerts/<alert_id>/explain', methods=['POST'])
def explain_alert(alert_id):
    """Get explanation for alert"""
    try:
        response = requests.post(f"{API_URL}/alerts/{alert_id}/explain", timeout=30)
        return jsonify(response.json())
    except:
        return jsonify({"error": "Failed to generate explanation"}), 500

@app.route('/api/upload/pcap', methods=['POST'])
def upload_pcap():
    """Upload and analyze PCAP file"""
    try:
        if 'file' not in request.files:
            return jsonify({"status": "error", "error": "No file provided"}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({"status": "error", "error": "No file selected"}), 400
        
        # Save file temporarily
        file_content = file.read()
        file.seek(0)
        
        # Forward to backend API
        files = {'file': (file.filename, file_content, 'application/octet-stream')}
        response = requests.post(f"{API_URL}/analyze/pcap", files=files, timeout=120)
        
        if response.status_code == 200:
            return jsonify(response.json())
        else:
            try:
                error_response = response.json()
            except ValueError:
                error_response = {}

            if isinstance(error_response, dict):
                error = error_response.get("detail") or error_response.get("error")
            else:
                error = None

            return jsonify({
                "status": "error",
                "error": error or f"API returned {response.status_code}"
            }), response.status_code
            
    except requests.exceptions.Timeout:
        return jsonify({"status": "error", "error": "Analysis timed out. File may be too large."}), 500
    except requests.exceptions.ConnectionError:
        return jsonify({"status": "error", "error": "Cannot connect to backend API. Make sure it's running."}), 500
    except Exception as e:
        return jsonify({"status": "error", "error": f"Upload failed: {str(e)}"}), 500

if __name__ == '__main__':
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║         SentinelTLS Fast Dashboard Starting...            ║
    ║              Lightweight Flask Interface                  ║
    ╚═══════════════════════════════════════════════════════════╝
    """)
    print(f"[*] Dashboard: http://localhost:5000")
    print(f"[*] API Backend: {API_URL}")
    print("\n[+] Dashboard ready for connections...\n")
    
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
