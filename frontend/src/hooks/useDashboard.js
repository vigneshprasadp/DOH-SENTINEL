// src/hooks/useDashboard.js — Enhanced central state for the advanced platform
import { useState, useEffect, useRef, useCallback } from 'react'
import { generatePacket, generateTrafficPoint, generateAlert, seedAlerts, generateAttackLog, generateInterventionLog } from '../lib/mockData'
import { WS_URL } from '../lib/constants'

const MAX_PACKETS        = 60
const MAX_TRAFFIC_POINTS = 40
const MAX_ATTACK_LOGS    = 30
const MAX_INTERVENTION   = 25

export function useDashboard() {
  // ─── Core metrics ───────────────────────────────────────────────
  const [metrics, setMetrics] = useState({
    packetsMonitored : 142380,
    activeThreats    : 3,
    aiConfidence     : 97.2,
    defenseStatus    : 'active',
    pps              : 0,
    uptime           : 0,
  })

  // ─── Live traffic ────────────────────────────────────────────────
  const [packets, setPackets] = useState([])
  const [trafficHistory, setTrafficHistory] = useState(() =>
    Array.from({ length: 20 }, (_, i) => {
      const p = generateTrafficPoint()
      return { ...p, ts: new Date(Date.now() - (20 - i) * 2000).toISOString() }
    })
  )

  // ─── Packet deep inspection ───────────────────────────────────────
  const [selectedPacket, setSelectedPacket] = useState(null)

  // ─── Alerts / logs ───────────────────────────────────────────────
  const [alerts, setAlerts]         = useState(() => seedAlerts(12))
  const [alertFilter, setAlertFilter] = useState('all')

  // ─── Cyber Attack Lab ────────────────────────────────────────────
  const [attackActive, setAttackActive]         = useState(false)
  const [attackType, setAttackType]             = useState(null)  // 'stealth'|'burst'|'exfil'
  const [attackLogs, setAttackLogs]             = useState([])
  const [attackIntensity, setAttackIntensity]   = useState(0)     // 0-100
  const [defenseStage, setDefenseStage]         = useState(-1)    // -1 = idle, 0-5 = active
  const [interventionLog, setInterventionLog]   = useState([])
  const [currentThreatScore, setCurrentThreatScore] = useState(8)
  const [activeModel, setActiveModel]           = useState('XGBoost')

  // ─── Autonomous Defense toggle ────────────────────────────────────
  const [aiDefenseEnabled, setAiDefenseEnabled] = useState(true)

  // ─── Simulation stage (for response center) ──────────────────────
  const [simStage, setSimStage] = useState(-1)

  // ─── WebSocket ───────────────────────────────────────────────────
  const [wsConnected, setWsConnected] = useState(false)
  const wsRef    = useRef(null)
  const pingRef  = useRef(null)
  const attackTimersRef = useRef([])

  // ─── WS connection (graceful degradation) ────────────────────────
  useEffect(() => {
    let mounted = true
    let retryTimeout

    const connect = () => {
      try {
        const ws = new WebSocket(WS_URL)
        wsRef.current = ws
        ws.onopen = () => {
          if (!mounted) return
          setWsConnected(true)
          pingRef.current = setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'ping' }))
          }, 30000)
        }
        ws.onmessage = (e) => {
          if (!mounted) return
          try { handleWsMessage(JSON.parse(e.data)) } catch (_) {}
        }
        ws.onclose = () => {
          if (!mounted) return
          setWsConnected(false)
          clearInterval(pingRef.current)
          retryTimeout = setTimeout(connect, 5000)
        }
        ws.onerror = () => ws.close()
      } catch (_) { setWsConnected(false) }
    }

    connect()
    return () => {
      mounted = false
      clearInterval(pingRef.current)
      clearTimeout(retryTimeout)
      wsRef.current?.close()
    }
  }, [])

  const handleWsMessage = useCallback((msg) => {
    if (msg.type === 'traffic_stats') {
      setMetrics(m => ({
        ...m,
        packetsMonitored: msg.total_packets ?? m.packetsMonitored,
        activeThreats:    msg.total_alerts   ?? m.activeThreats,
        pps:              msg.current_pps    ?? m.pps,
        uptime:           msg.uptime_sec     ?? m.uptime,
      }))
    }
    if (msg.type === 'packet_event' || msg.type === 'alert') {
      ingestPacket({
        id: msg.id ?? Date.now(),
        timestamp:    msg.timestamp    ?? new Date().toISOString(),
        source_ip:    msg.source_ip    ?? '—',
        destination:  msg.destination  ?? '—',
        traffic_type: msg.traffic_type ?? 'DoH',
        risk:         msg.risk         ?? 'safe',
        threat_score: msg.threat_score ?? 0,
        size:         msg.size         ?? 0,
        protocol:     msg.protocol     ?? 'HTTPS',
      })
    }
  }, [])

  // ─── Simulation ticker (always-on fallback) ───────────────────────
  useEffect(() => {
    const tick = setInterval(() => {
      const pkt = generatePacket()
      ingestPacket(pkt)
      setTrafficHistory(prev => {
        const next = generateTrafficPoint(prev[prev.length - 1])
        const updated = [...prev, next]
        return updated.length > MAX_TRAFFIC_POINTS ? updated.slice(-MAX_TRAFFIC_POINTS) : updated
      })
      setMetrics(m => ({
        ...m,
        packetsMonitored: m.packetsMonitored + Math.floor(1 + Math.random() * 8),
        pps: +(3 + Math.random() * 12).toFixed(1),
      }))
    }, 2000)
    return () => clearInterval(tick)
  }, [])

  const ingestPacket = useCallback((pkt) => {
    setPackets(prev => {
      const updated = [pkt, ...prev]
      return updated.length > MAX_PACKETS ? updated.slice(0, MAX_PACKETS) : updated
    })
    setCurrentThreatScore(pkt.threat_score)
    if (pkt.risk === 'malicious' || pkt.risk === 'suspicious') {
      setAlerts(prev => {
        const a = generateAlert(Date.now(), pkt.risk)
        a.source_ip = pkt.source_ip
        const updated = [a, ...prev]
        return updated.length > 60 ? updated.slice(0, 60) : updated
      })
      if (pkt.risk === 'malicious') {
        setMetrics(m => ({ ...m, activeThreats: m.activeThreats + 1 }))
      }
    }
  }, [])

  // ─── Cyber Attack Lab ─────────────────────────────────────────────
  const startAttack = useCallback((type) => {
    if (attackActive) return
    // Clear previous timers
    attackTimersRef.current.forEach(clearTimeout)
    attackTimersRef.current = []

    setAttackType(type)
    setAttackActive(true)
    setAttackLogs([])
    setInterventionLog([])
    setDefenseStage(-1)
    setAttackIntensity(0)

    const ATTACK_MESSAGES = {
      stealth: [
        'Initializing stealth DoH tunnel...',
        'Establishing HTTPS session to resolver',
        'Encoding payload in DNS TXT records',
        'Low-frequency exfiltration started',
        'Rotating source IPs to evade detection',
        'Injecting covert DNS queries...',
        'Tunnel active — data flowing covertly',
        'Heartbeat packet sent to C2 server',
      ],
      burst: [
        'Launching burst DNS flood attack...',
        'Sending 2,400 packets/sec...',
        'Overwhelming DNS resolver cache',
        'Injecting malformed DoH requests',
        'Amplification factor: 12x',
        'Tunnel capacity at 94%',
        'Rapid-fire exfiltration active',
      ],
      exfil: [
        'Starting data exfiltration via DoH...',
        'Encoding sensitive data in DNS labels',
        'Splitting payload across TXT records',
        'Bypassing DPI with encrypted tunnel',
        'Exfiltrating 4.7 MB of credentials...',
        'Chunking data into 63-byte labels',
        'C2 server acknowledging packets',
      ],
    }

    const msgs = ATTACK_MESSAGES[type] || ATTACK_MESSAGES.stealth

    // Attacker log messages
    msgs.forEach((msg, i) => {
      const t = setTimeout(() => {
        setAttackLogs(prev => {
          const log = { id: Date.now() + i, msg, ts: new Date().toISOString() }
          const updated = [log, ...prev]
          return updated.length > MAX_ATTACK_LOGS ? updated.slice(0, MAX_ATTACK_LOGS) : updated
        })
        setAttackIntensity(Math.min(100, (i + 1) * (100 / msgs.length)))
      }, i * 1400)
      attackTimersRef.current.push(t)
    })

    // AI defense activates after ~2 seconds
    const DEFENSE_MESSAGES = [
      'Anomalous DoH traffic detected on port 443',
      'Entropy score 0.91 — exceeds threshold',
      'ML ensemble inference: MALICIOUS (94.7%)',
      'Tunnel signature matched in threat database',
      `Autonomous intervention ${aiDefenseEnabled ? 'initiated' : 'queued (manual mode)'}`,
      'Tunnel neutralized — session terminated',
    ]

    DEFENSE_MESSAGES.forEach((dmsg, i) => {
      const t = setTimeout(() => {
        setDefenseStage(i)
        setInterventionLog(prev => {
          const log = { id: Date.now() + i + 100, msg: dmsg, ts: new Date().toISOString(), stage: i }
          const updated = [log, ...prev]
          return updated.length > MAX_INTERVENTION ? updated.slice(0, MAX_INTERVENTION) : updated
        })
        if (i === 2) {
          // Inject malicious packet at ML inference stage
          const pkt = generatePacket()
          pkt.risk = 'malicious'
          pkt.threat_score = 75 + Math.random() * 25
          ingestPacket(pkt)
        }
      }, 2000 + i * 1600)
      attackTimersRef.current.push(t)
    })

    // Auto-stop after all messages
    const stopT = setTimeout(() => {
      setAttackActive(false)
      setAttackIntensity(0)
      setDefenseStage(-1)
      setSimStage(-1)
    }, 2000 + DEFENSE_MESSAGES.length * 1600 + 3000)
    attackTimersRef.current.push(stopT)

    // Drive simStage for response center
    for (let s = 0; s < 6; s++) {
      const t = setTimeout(() => setSimStage(s), 2000 + s * 1600)
      attackTimersRef.current.push(t)
    }
  }, [attackActive, aiDefenseEnabled, ingestPacket])

  const stopAttack = useCallback(() => {
    attackTimersRef.current.forEach(clearTimeout)
    attackTimersRef.current = []
    setAttackActive(false)
    setAttackIntensity(0)
    setDefenseStage(-1)
    setSimStage(-1)
  }, [])

  // ─── Filtered alerts ──────────────────────────────────────────────
  const filteredAlerts = alertFilter === 'all'
    ? alerts
    : alerts.filter(a => {
        if (alertFilter === 'critical') return a.risk === 'malicious'
        return a.risk === alertFilter
      })

  return {
    metrics, packets, trafficHistory,
    selectedPacket, setSelectedPacket,
    alerts, filteredAlerts, alertFilter, setAlertFilter,
    attackActive, attackType, attackLogs, attackIntensity,
    defenseStage, interventionLog,
    currentThreatScore, activeModel,
    aiDefenseEnabled, setAiDefenseEnabled,
    simStage,
    wsConnected,
    startAttack, stopAttack,
  }
}
