// src/lib/constants.js
// Centralised configuration for the DoH Sentinel frontend.

export const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:8000/api/ws/stream'
export const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:8000/api'

export const RISK_LEVELS = {
  safe:       { label: 'Safe',       color: '#10b981', bg: 'bg-emerald-500/10', text: 'text-emerald-400', border: 'border-emerald-500/30' },
  suspicious: { label: 'Suspicious', color: '#f59e0b', bg: 'bg-amber-500/10',   text: 'text-amber-400',   border: 'border-amber-500/30'   },
  malicious:  { label: 'Malicious',  color: '#ef4444', bg: 'bg-red-500/10',     text: 'text-red-400',     border: 'border-red-500/30'     },
}

export const ML_MODELS = [
  { id: 'rf',   name: 'Random Forest',  status: 'active',  confidence: 96.2, latency: 2.1  },
  { id: 'xgb',  name: 'XGBoost',        status: 'active',  confidence: 97.8, latency: 1.4  },
  { id: 'lgbm', name: 'LightGBM',       status: 'active',  confidence: 97.1, latency: 1.2  },
  { id: 'nn',   name: 'Neural Network', status: 'standby', confidence: 95.4, latency: 4.7  },
]

export const SHAP_FEATURES = [
  { name: 'Packet Entropy',         value: 0.87, description: 'High entropy signals random/encrypted tunnel payloads' },
  { name: 'Request Frequency',      value: 0.74, description: 'Abnormally high DNS request rate per second' },
  { name: 'Payload Size Variance',  value: 0.68, description: 'Inconsistent payload sizes indicate encoding overhead' },
  { name: 'Timing Anomaly',         value: 0.61, description: 'Beaconing pattern detected in packet intervals' },
  { name: 'Tunnel Indicator Score', value: 0.55, description: 'Composite score of tunnel-like communication markers' },
  { name: 'Response Length',        value: 0.42, description: 'Longer DNS responses suggest embedded payload data' },
  { name: 'Query Label Count',      value: 0.39, description: 'Unusually long or numerous DNS query subdomains' },
  { name: 'TTL Deviation',          value: 0.28, description: 'Short TTL values used to minimize DNS caching' },
]

export const ARCHITECTURE_NODES = [
  { id: 'traffic',   label: 'User Traffic',          icon: 'Globe',          desc: 'Encrypted HTTPS/DNS packets from network interfaces' },
  { id: 'sniffer',   label: 'Packet Sniffer',         icon: 'Radar',          desc: 'Libpcap-based sniffer captures raw network frames' },
  { id: 'extractor', label: 'Feature Extractor',      icon: 'Cpu',            desc: 'Extracts 20+ statistical features from each packet' },
  { id: 'ml',        label: 'ML Detection Engine',    icon: 'BrainCircuit',   desc: 'Ensemble of RF, XGBoost, LightGBM, and Neural Network' },
  { id: 'intel',     label: 'Threat Intelligence',    icon: 'Database',       desc: 'Correlates against known threat indicators and feeds' },
  { id: 'response',  label: 'Response Engine',        icon: 'ShieldAlert',    desc: 'Triggers automated defensive actions on high-risk detections' },
  { id: 'dashboard', label: 'Dashboard Alert',        icon: 'LayoutDashboard',desc: 'Real-time WebSocket push to SOC analyst dashboard' },
]
