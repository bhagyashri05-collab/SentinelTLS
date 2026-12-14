"""
Database operations for storing alerts and flow data
"""

import sqlite3
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
from utils.config import DB_PATH


class AlertDatabase:
    """Manages SQLite database for alerts and flow history"""
    
    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize database schema"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Alerts table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                threat_type TEXT NOT NULL,
                confidence REAL NOT NULL,
                anomaly_score REAL,
                flow_metadata TEXT,
                explanation TEXT,
                status TEXT DEFAULT 'active',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Prevention actions table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS prevention_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER,
                action_type TEXT NOT NULL,
                target_ip TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                executed_at TEXT,
                details TEXT,
                FOREIGN KEY (alert_id) REFERENCES alerts(id)
            )
        """)
        
        # Flow history table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS flow_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id TEXT UNIQUE NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                start_time TEXT,
                end_time TEXT,
                packet_count INTEGER,
                bytes_total INTEGER,
                features TEXT,
                classification TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        conn.commit()
        conn.close()
    
    def add_alert(self, alert_data: Dict) -> int:
        """Add new alert to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO alerts (
                timestamp, src_ip, dst_ip, src_port, dst_port,
                threat_type, confidence, anomaly_score, flow_metadata, explanation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert_data.get('timestamp', datetime.now().isoformat()),
            alert_data['src_ip'],
            alert_data['dst_ip'],
            alert_data.get('src_port'),
            alert_data.get('dst_port'),
            alert_data['threat_type'],
            alert_data['confidence'],
            alert_data.get('anomaly_score'),
            json.dumps(alert_data.get('flow_metadata', {})),
            alert_data.get('explanation', '')
        ))
        
        alert_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return alert_id
    
    def add_prevention_action(self, action_data: Dict) -> int:
        """Log prevention action"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO prevention_actions (
                alert_id, action_type, target_ip, status, executed_at, details
            ) VALUES (?, ?, ?, ?, ?, ?)
        """, (
            action_data.get('alert_id'),
            action_data['action_type'],
            action_data['target_ip'],
            action_data.get('status', 'executed'),
            datetime.now().isoformat(),
            json.dumps(action_data.get('details', {}))
        ))
        
        action_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return action_id
    
    def get_recent_alerts(self, limit: int = 100) -> List[Dict]:
        """Get recent alerts"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM alerts 
            ORDER BY created_at DESC 
            LIMIT ?
        """, (limit,))
        
        alerts = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        # Parse JSON fields
        for alert in alerts:
            if alert['flow_metadata']:
                alert['flow_metadata'] = json.loads(alert['flow_metadata'])
        
        return alerts
    
    def get_alerts_by_threat_type(self, threat_type: str) -> List[Dict]:
        """Get alerts filtered by threat type"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM alerts 
            WHERE threat_type = ?
            ORDER BY created_at DESC
        """, (threat_type,))
        
        alerts = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return alerts
    
    def get_threat_statistics(self) -> Dict:
        """Get threat statistics for dashboard"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Total alerts
        cursor.execute("SELECT COUNT(*) FROM alerts")
        total_alerts = cursor.fetchone()[0]
        
        # Alerts by type
        cursor.execute("""
            SELECT threat_type, COUNT(*) as count 
            FROM alerts 
            GROUP BY threat_type
        """)
        alerts_by_type = {row[0]: row[1] for row in cursor.fetchall()}
        
        # Recent alerts (last 24 hours)
        cursor.execute("""
            SELECT COUNT(*) FROM alerts 
            WHERE datetime(created_at) > datetime('now', '-1 day')
        """)
        recent_alerts = cursor.fetchone()[0]
        
        # Prevention actions
        cursor.execute("SELECT COUNT(*) FROM prevention_actions")
        total_actions = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            'total_alerts': total_alerts,
            'alerts_by_type': alerts_by_type,
            'recent_alerts_24h': recent_alerts,
            'total_prevention_actions': total_actions
        }
    
    def get_prevention_actions(self, limit: int = 50) -> List[Dict]:
        """Get recent prevention actions"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT pa.*, a.threat_type, a.confidence
            FROM prevention_actions pa
            LEFT JOIN alerts a ON pa.alert_id = a.id
            ORDER BY pa.executed_at DESC
            LIMIT ?
        """, (limit,))
        
        actions = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return actions
    
    def clear_old_data(self, days: int = 7):
        """Clear data older than specified days"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            DELETE FROM alerts 
            WHERE datetime(created_at) < datetime('now', '-' || ? || ' days')
        """, (days,))
        
        cursor.execute("""
            DELETE FROM flow_history 
            WHERE datetime(created_at) < datetime('now', '-' || ? || ' days')
        """, (days,))
        
        conn.commit()
        conn.close()
