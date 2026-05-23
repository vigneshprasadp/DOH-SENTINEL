// src/lib/mockData.js — Enhanced realistic mock data generators

const SAFE_IPS        = ['192.168.1.10','10.0.0.15','172.16.0.5','192.168.2.25','10.0.1.100','10.10.0.33']
const SUSPICIOUS_IPS  = ['185.220.101.47','198.51.100.23','203.0.113.88','104.21.45.12']
const MALICIOUS_IPS   = ['45.142.212.100','91.108.56.22','198.199.120.5','185.130.5.231']
const DESTINATIONS    = ['cloudflare-dns.com','dns.google','quad9.net','8.8.8.8:443','1.1.1.1:443','unknown-resolver.xyz','doh.opendns.com']
const ML_MODELS_LIST  = ['Random Forest','XGBoost','LightGBM','Neural Network']
const ACTIONS         = ['Block IP at firewall','Rate-limit connection','Isolate traffic stream','Alert SOC analyst','Flag for review','Terminate tunnel session']
const ATTACK_TYPES    = ['DoH Tunnel','DNS Exfiltration','Burst Flood','Stealth Covert Channel','C2 Beacon']

let _id = 1000

export function generatePacket() {
  const rand = Math.random()
  let risk, srcIP, score
  if (rand < 0.68) {
    risk = 'safe'; srcIP = SAFE_IPS[Math.floor(Math.random() * SAFE_IPS.length)]; score = Math.random() * 25
  } else if (rand < 0.88) {
    risk = 'suspicious'; srcIP = SUSPICIOUS_IPS[Math.floor(Math.random() * SUSPICIOUS_IPS.length)]; score = 30 + Math.random() * 38
  } else {
    risk = 'malicious'; srcIP = MALICIOUS_IPS[Math.floor(Math.random() * MALICIOUS_IPS.length)]; score = 70 + Math.random() * 30
  }
  return {
    id:           _id++,
    timestamp:    new Date().toISOString(),
    source_ip:    srcIP,
    destination:  DESTINATIONS[Math.floor(Math.random() * DESTINATIONS.length)],
    dest_ip:      `${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}`,
    traffic_type: Math.random() > 0.4 ? 'DoH' : 'DNS',
    risk,
    threat_score: score,
    size:         Math.floor(200 + Math.random() * 1200),
    protocol:     Math.random() > 0.3 ? 'HTTPS/1.1' : 'UDP',
    tls_session:  `TLS1.3-${Math.random().toString(36).substring(2,10).toUpperCase()}`,
    // DNS features
    entropy:          +(0.3 + Math.random() * 0.6).toFixed(3),
    req_frequency:    Math.floor(10 + Math.random() * 340),
    query_length:     Math.floor(12 + Math.random() * 52),
    timing_pattern:   risk === 'malicious' ? 'Periodic/Beaconing' : 'Random',
    tunnel_prob:      risk === 'malicious' ? +(0.7 + Math.random() * 0.3).toFixed(3) : +(Math.random() * 0.25).toFixed(3),
    // ML analysis
    model:            ML_MODELS_LIST[Math.floor(Math.random() * ML_MODELS_LIST.length)],
    confidence:       +(85 + Math.random() * 14).toFixed(1),
    shap_top_feature: risk === 'malicious' ? 'Packet Entropy' : 'Request Frequency',
  }
}

export function generateTrafficPoint(prev) {
  return {
    ts:         new Date().toISOString(),
    benign:     Math.max(0, ((prev?.benign     ?? 120) + (Math.random() * 40 - 20)) | 0),
    suspicious: Math.max(0, ((prev?.suspicious ?? 18)  + (Math.random() * 10 - 5))  | 0),
    malicious:  Math.max(0, ((prev?.malicious  ?? 4)   + (Math.random() * 4  - 2))  | 0),
  }
}

export function generateAlert(id, risk = 'malicious') {
  const src = risk === 'malicious' ? MALICIOUS_IPS : SUSPICIOUS_IPS
  return {
    id,
    severity:     risk === 'malicious' ? 'critical' : risk === 'suspicious' ? 'high' : 'low',
    risk,
    source_ip:    src[Math.floor(Math.random() * src.length)],
    attack_type:  ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)],
    time:         new Date().toISOString(),
    model:        ML_MODELS_LIST[Math.floor(Math.random() * ML_MODELS_LIST.length)],
    action:       ACTIONS[Math.floor(Math.random() * ACTIONS.length)],
    threat_score: risk === 'malicious' ? (70 + Math.random() * 30).toFixed(1) : (30 + Math.random() * 39).toFixed(1),
  }
}

export function seedAlerts(count = 12) {
  return Array.from({ length: count }, (_, i) => {
    const r = Math.random()
    const risk = r < 0.4 ? 'malicious' : r < 0.7 ? 'suspicious' : 'safe'
    return generateAlert(i + 1, risk)
  })
}

// Attack lab log generators (used by useDashboard)
export function generateAttackLog(type, index) {
  return { id: Date.now() + index, ts: new Date().toISOString(), type, index }
}

export function generateInterventionLog(stage) {
  return { id: Date.now() + stage, ts: new Date().toISOString(), stage }
}
