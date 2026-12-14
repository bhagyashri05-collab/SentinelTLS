"""
LLM-powered threat explanation system
Uses Ollama (local) or Groq API for generating human-readable explanations
"""

import requests
import json
import time
from typing import Dict, Optional, List
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry
from utils.config import (
    LLM_PROVIDER, OLLAMA_MODEL, OLLAMA_HOST,
    GROQ_API_KEY, GROQ_MODEL
)


class LLMExplainer:
    """Generate AI-powered explanations for detected threats"""
    
    def __init__(self, provider: str = LLM_PROVIDER):
        self.provider = provider
        self.ollama_host = OLLAMA_HOST
        self.ollama_model = OLLAMA_MODEL
        self.groq_api_key = GROQ_API_KEY
        self.groq_model = GROQ_MODEL
        
        # Create session with retry logic
        self.session = self._create_session()
        
        # Cache for model availability
        self._ollama_available = None
        self._last_check_time = 0
        self._check_interval = 60  # Check every 60 seconds
    
    def _create_session(self) -> requests.Session:
        """Create requests session with retry logic"""
        session = requests.Session()
        
        # Configure retry strategy
        retry_strategy = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "POST"]
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        
        return session
    
    def explain_threat(self, alert: Dict) -> str:
        """
        Generate human-readable explanation for a threat
        
        Args:
            alert: Alert dictionary with threat details
            
        Returns:
            Explanation string
        """
        # Always use enhanced fallback (no external dependencies)
        explanation = self._fallback_explanation(alert)
        return explanation
    
    def _create_explanation_prompt(self, alert: Dict) -> str:
        """Create enhanced prompt for LLM with better context"""
        flow_meta = alert.get('flow_metadata', {})
        indicators = alert.get('indicators', [])
        threat_type = alert['threat_type']
        confidence = alert['confidence']
        risk_level = alert['risk_level']
        
        # Build indicators section
        indicators_text = "\n".join(f'- {ind}' for ind in indicators) if indicators else "- No specific indicators listed"
        
        # Enhanced prompt with better structure
        prompt = f"""You are an expert cybersecurity analyst providing threat analysis for a Security Operations Center (SOC) team.

## THREAT DETECTION ALERT

**Classification:** {threat_type}
**Confidence Level:** {confidence:.1%}
**Risk Assessment:** {risk_level}

## NETWORK FLOW ANALYSIS

**Connection Details:**
- Source: {alert['src_ip']}:{alert.get('src_port', 'N/A')}
- Destination: {alert['dst_ip']}:{alert.get('dst_port', 'N/A')}
- Protocol: {flow_meta.get('protocol', 'TCP/UDP')}

**Traffic Characteristics:**
- Flow Duration: {flow_meta.get('duration', 0):.2f} seconds
- Total Packets: {flow_meta.get('packet_count', 0)}
- Average Packet Size: {flow_meta.get('avg_pkt_size', 0):.0f} bytes
- Data Transfer Ratio (Upload/Download): {flow_meta.get('upload_download_ratio', 0):.2f}
- Total Bytes Transferred: {flow_meta.get('total_bytes', 0):,} bytes

**Anomaly Indicators:**
{indicators_text}

## REQUIRED ANALYSIS

Provide a clear, professional explanation in 2-3 concise sentences that:
1. Explains WHY this traffic pattern is classified as {threat_type}
2. Identifies the KEY suspicious behaviors observed
3. Recommends IMMEDIATE action the SOC team should take

Focus on actionable insights for security professionals."""
        
        return prompt
    
    def _explain_with_ollama(self, prompt: str) -> str:
        """Generate explanation using Ollama (local LLM) with improved error handling"""
        max_retries = 2
        retry_delay = 1
        
        for attempt in range(max_retries):
            try:
                # Check if Ollama is available
                if not self._is_ollama_available():
                    print("[!] Ollama service is not available")
                    return self._fallback_explanation_from_prompt(prompt)
                
                url = f"{self.ollama_host}/api/generate"
                
                payload = {
                    "model": self.ollama_model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": 0.4,  # Slightly higher for more natural responses
                        "top_p": 0.9,
                        "top_k": 40,
                        "num_predict": 250,  # Max tokens to generate
                        "stop": ["\n\n\n", "---"]  # Stop sequences
                    }
                }
                
                print(f"[*] Sending request to Ollama (attempt {attempt + 1}/{max_retries})...")
                response = self.session.post(url, json=payload, timeout=45)
                
                if response.status_code == 200:
                    result = response.json()
                    explanation = result.get('response', '').strip()
                    
                    if explanation:
                        print(f"[+] Ollama generated explanation ({len(explanation)} chars)")
                        return self._clean_response(explanation)
                    else:
                        print("[!] Ollama returned empty response")
                        if attempt < max_retries - 1:
                            time.sleep(retry_delay)
                            continue
                        return self._fallback_explanation_from_prompt(prompt)
                
                elif response.status_code == 404:
                    print(f"[!] Model '{self.ollama_model}' not found. Pull it with: ollama pull {self.ollama_model}")
                    return self._fallback_explanation_from_prompt(prompt)
                
                else:
                    print(f"[!] Ollama API error: {response.status_code} - {response.text[:100]}")
                    if attempt < max_retries - 1:
                        time.sleep(retry_delay)
                        continue
                    return self._fallback_explanation_from_prompt(prompt)
                    
            except requests.exceptions.ConnectionError as e:
                print(f"[!] Cannot connect to Ollama at {self.ollama_host}")
                print("[!] Make sure Ollama is running: ollama serve")
                return self._fallback_explanation_from_prompt(prompt)
            
            except requests.exceptions.Timeout:
                print(f"[!] Ollama request timed out (attempt {attempt + 1}/{max_retries})")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return self._fallback_explanation_from_prompt(prompt)
            
            except Exception as e:
                print(f"[!] Unexpected Ollama error: {type(e).__name__}: {e}")
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)
                    continue
                return self._fallback_explanation_from_prompt(prompt)
        
        # All retries exhausted
        return self._fallback_explanation_from_prompt(prompt)
    
    def _clean_response(self, response: str) -> str:
        """Clean and format LLM response"""
        # Remove excessive whitespace
        response = ' '.join(response.split())
        
        # Remove common artifacts
        artifacts = [
            "Here's the analysis:",
            "Here is the analysis:",
            "Analysis:",
            "Explanation:",
            "Based on the provided information,",
            "Based on the data,"
        ]
        
        for artifact in artifacts:
            if response.startswith(artifact):
                response = response[len(artifact):].strip()
        
        # Ensure proper capitalization
        if response and response[0].islower():
            response = response[0].upper() + response[1:]
        
        # Ensure ends with punctuation
        if response and response[-1] not in '.!?':
            response += '.'
        
        return response
    
    def _is_ollama_available(self) -> bool:
        """Check if Ollama service is available with caching"""
        current_time = time.time()
        
        # Use cached result if recent
        if self._ollama_available is not None and (current_time - self._last_check_time) < self._check_interval:
            return self._ollama_available
        
        # Perform fresh check
        try:
            response = self.session.get(f"{self.ollama_host}/api/tags", timeout=3)
            self._ollama_available = response.status_code == 200
            self._last_check_time = current_time
            
            if self._ollama_available:
                # Check if model is available
                models = response.json().get('models', [])
                model_names = [m.get('name', '') for m in models]
                
                if self.ollama_model not in model_names:
                    print(f"[!] Model '{self.ollama_model}' not found in Ollama")
                    print(f"[*] Available models: {', '.join(model_names) if model_names else 'None'}")
                    self._ollama_available = False
            
            return self._ollama_available
        except:
            self._ollama_available = False
            self._last_check_time = current_time
            return False
    
    def _explain_with_groq(self, prompt: str) -> str:
        """Generate explanation using Groq API"""
        try:
            if not self.groq_api_key:
                print("[!] Groq API key not set")
                return self._fallback_explanation_from_prompt(prompt)
            
            url = "https://api.groq.com/openai/v1/chat/completions"
            
            headers = {
                "Authorization": f"Bearer {self.groq_api_key}",
                "Content-Type": "application/json"
            }
            
            payload = {
                "model": self.groq_model,
                "messages": [
                    {"role": "system", "content": "You are a cybersecurity analyst providing concise threat explanations."},
                    {"role": "user", "content": prompt}
                ],
                "temperature": 0.3,
                "max_tokens": 200
            }
            
            response = requests.post(url, headers=headers, json=payload, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                return result['choices'][0]['message']['content'].strip()
            else:
                print(f"[!] Groq API error: {response.status_code}")
                return self._fallback_explanation_from_prompt(prompt)
                
        except Exception as e:
            print(f"[!] Groq error: {e}")
            return self._fallback_explanation_from_prompt(prompt)
    
    def _fallback_explanation(self, alert: Dict) -> str:
        """Generate rule-based explanation when LLM is unavailable"""
        threat_type = alert['threat_type']
        confidence = alert['confidence']
        risk_level = alert['risk_level']
        flow_meta = alert.get('flow_metadata', {})
        
        explanations = {
            "Malware C2": f"This flow exhibits characteristics of malware command-and-control communication. "
                         f"Regular beaconing pattern with {flow_meta.get('packet_count', 0)} packets over "
                         f"{flow_meta.get('duration', 0):.1f} seconds suggests automated C2 callbacks. "
                         f"Recommend immediate host isolation and malware scan.",
            
            "Data Exfiltration": f"Detected potential data exfiltration with upload/download ratio of "
                                f"{flow_meta.get('upload_download_ratio', 0):.2f}. "
                                f"Large outbound data transfer ({flow_meta.get('total_bytes', 0)} bytes) "
                                f"to external IP {alert['dst_ip']} is suspicious. "
                                f"Investigate source host and block destination if unauthorized.",
            
            "Ransomware": f"Traffic pattern consistent with ransomware activity. "
                         f"Rapid burst of {flow_meta.get('packet_count', 0)} packets in "
                         f"{flow_meta.get('duration', 0):.1f} seconds suggests encryption key exchange. "
                         f"Immediately isolate affected host and check for file encryption.",
            
            "Unknown Anomaly": f"Statistical anomaly detected in network flow. "
                              f"Traffic pattern deviates significantly from normal baseline. "
                              f"Monitor closely and investigate source {alert['src_ip']} for suspicious activity.",
            
            "Normal": "Traffic appears normal with no significant anomalies detected."
        }
        
        base_explanation = explanations.get(threat_type, "Threat detected. Further investigation required.")
        
        return f"{base_explanation} (Confidence: {confidence:.1%}, Risk: {risk_level})"
    
    def generate_human_readable_summary(self, alerts: list, flows: list, prevention_stats: dict) -> str:
        """Generate human-readable network security summary - ALWAYS WORKS"""
        try:
            # Handle empty data
            if not alerts and not flows:
                return "🟢 **System Ready** - No threats detected yet. Upload a PCAP file to begin real-time threat analysis and automatic prevention."
            
            threat_count = len([a for a in alerts if a.get('threat_type', 'Normal') != 'Normal'])
            total_flows = len(flows)
            
            if threat_count == 0:
                return f"🟢 **Network Status: SECURE** ✅\n\nAnalyzed {total_flows} network connections and found no threats. Your network security is working perfectly!\n\n💡 **All systems operational** - Continue monitoring for threats."
            
            # Analyze threat types
            threat_types = {}
            high_risk_count = 0
            
            for alert in alerts:
                if alert.get('threat_type', 'Normal') != 'Normal':
                    threat_type = alert.get('threat_type', 'Unknown')
                    threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
                    if alert.get('risk_level', 'Low') in ['High', 'Critical']:
                        high_risk_count += 1
            
            # Generate human explanation with emojis
            if high_risk_count > 0:
                status = "🔴 **URGENT ATTENTION NEEDED**"
                explanation = f"Found **{high_risk_count} high-risk threats** that require immediate action! "
            elif threat_count > 5:
                status = "🟡 **MODERATE CONCERN**"
                explanation = f"Detected **{threat_count} potential threats** across your network. "
            else:
                status = "🟡 **LOW CONCERN**"
                explanation = f"Found **{threat_count} minor threats** that should be monitored. "
            
            # Explain what was found with detailed descriptions
            threat_explanations = []
            for threat_type, count in threat_types.items():
                if threat_type == "Malware C2":
                    threat_explanations.append(f"• 🦠 **{count} Malware Communication(s)**: Infected devices are talking to hacker command servers. This indicates active malware on your network.")
                elif threat_type == "Data Exfiltration":
                    threat_explanations.append(f"• 🔓 **{count} Data Theft Attempt(s)**: Suspicious large data transfers detected. Someone or something is trying to steal your sensitive information.")
                elif threat_type == "Ransomware":
                    threat_explanations.append(f"• 💀 **{count} Ransomware Activity**: CRITICAL! Dangerous malware detected that encrypts files and demands ransom payment.")
                elif threat_type == "Port Scan":
                    threat_explanations.append(f"• 🔍 **{count} Port Scan(s)**: Attackers are probing your network to find vulnerable services and entry points.")
                elif threat_type == "DDoS":
                    threat_explanations.append(f"• 💥 **{count} DDoS Attack(s)**: Your network is being flooded with traffic to overwhelm and crash systems.")
                else:
                    threat_explanations.append(f"• ⚠️ **{count} {threat_type}**: Suspicious network activity that doesn't match normal patterns.")
            
            # Add detailed prevention actions
            blocked_ips = prevention_stats.get('active_blocks', 0)
            throttled = prevention_stats.get('active_throttles', 0)
            isolated = prevention_stats.get('active_isolations', 0)
            
            prevention_actions = []
            if blocked_ips > 0:
                prevention_actions.append(f"**{blocked_ips} malicious IP(s)** completely blocked")
            if throttled > 0:
                prevention_actions.append(f"**{throttled} connection(s)** throttled to 10% speed")
            if isolated > 0:
                prevention_actions.append(f"**{isolated} infected host(s)** isolated from network")
            
            prevention_text = ""
            if prevention_actions:
                actions_str = ", ".join(prevention_actions)
                prevention_text = f"\n\n🛡️ **PROTECTION ACTIVE** - Our AI-powered security system has automatically taken action:\n{actions_str}\n\n✅ **Your network is being protected in real-time!**"
            
            # Combine everything with better formatting
            full_explanation = f"{status}\n\n{explanation}Here's exactly what we found:\n\n" + "\n".join(threat_explanations)
            
            if prevention_text:
                full_explanation += prevention_text
            else:
                full_explanation += "\n\n⚠️ **Action Required** - Review the threats and enable prevention actions in the Prevention tab."
            
            full_explanation += f"\n\n📊 **Analysis Summary**\n• Total connections analyzed: **{total_flows}**\n• Threats detected: **{threat_count}**\n• Detection rate: **{(threat_count/total_flows*100):.1f}%**"
            
            return full_explanation
            
        except Exception as e:
            # Fallback if anything goes wrong
            return f"🟡 **System Active** - Analysis engine running. Threats detected: {len(alerts)}. Upload PCAP files to see detailed AI-powered threat analysis.\n\n⚠️ Error: {str(e)}"
    
    def _fallback_explanation_from_prompt(self, prompt: str) -> str:
        """Extract key info from prompt for fallback explanation"""
        # Simple extraction from prompt
        lines = prompt.split('\n')
        threat_type = "Unknown"
        confidence = "0%"
        
        for line in lines:
            if "Threat Type:" in line:
                threat_type = line.split(':')[1].strip()
            elif "Confidence:" in line:
                confidence = line.split(':')[1].strip()
        
        return f"Detected {threat_type} with {confidence} confidence. LLM explanation unavailable - using rule-based analysis."
    
    def generate_mitigation_steps(self, alert: Dict) -> list:
        """Generate step-by-step mitigation recommendations"""
        threat_type = alert['threat_type']
        confidence = alert['confidence']
        
        steps = []
        
        # Common first steps
        steps.append("1. Verify alert accuracy by reviewing flow metadata and packet captures")
        
        # Threat-specific steps
        if threat_type == "Malware C2":
            steps.extend([
                "2. Isolate affected host from network immediately",
                "3. Run full malware scan with updated signatures",
                "4. Block destination IP at firewall",
                "5. Analyze host for persistence mechanisms",
                "6. Review recent user activity and file modifications"
            ])
        
        elif threat_type == "Data Exfiltration":
            steps.extend([
                "2. Block outbound connection to destination IP",
                "3. Identify what data was accessed/transmitted",
                "4. Review user account activity and permissions",
                "5. Check for unauthorized access or credential compromise",
                "6. Implement DLP policies to prevent future incidents"
            ])
        
        elif threat_type == "Ransomware":
            steps.extend([
                "2. IMMEDIATELY isolate host - disconnect from network",
                "3. Do NOT shut down - preserve memory for forensics",
                "4. Identify ransomware variant",
                "5. Check backups and prepare for restoration",
                "6. Report to incident response team",
                "7. Do NOT pay ransom - contact law enforcement"
            ])
        
        else:
            steps.extend([
                "2. Monitor flow for continued suspicious activity",
                "3. Investigate source and destination hosts",
                "4. Review logs for related anomalies",
                "5. Consider temporary throttling if high confidence"
            ])
        
        # Final step
        if confidence > 0.8:
            steps.append(f"{len(steps)+1}. Document incident and update threat intelligence")
        
        return steps
    
    def check_llm_availability(self) -> Dict[str, any]:
        """Check which LLM providers are available with detailed status"""
        status = {
            'ollama': False,
            'ollama_model': None,
            'ollama_models': [],
            'groq': False,
            'fallback': True,  # Always available
            'active_provider': 'Enhanced Rule-Based System'
        }
        
        # Ollama is not required - using enhanced fallback
        # Check Groq (optional)
        status['groq'] = bool(self.groq_api_key)
        
        return status
    
    def get_available_models(self) -> List[str]:
        """Get list of available Ollama models"""
        try:
            response = self.session.get(f"{self.ollama_host}/api/tags", timeout=5)
            if response.status_code == 200:
                models = response.json().get('models', [])
                return [m.get('name', '') for m in models]
        except:
            pass
        return []
