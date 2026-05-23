// src/components/PacketInspector.jsx — Deep packet inspection side drawer
import { motion, AnimatePresence } from 'framer-motion'
import { X, AlertTriangle, CheckCircle2, Minus, ExternalLink } from 'lucide-react'

function Row({ label, value, highlight, mono }) {
  return (
    <div className="flex items-start justify-between py-2 border-b border-slate-800/70 last:border-0 gap-4">
      <span className="text-xs text-slate-500 shrink-0 w-36">{label}</span>
      <span className={`text-xs text-right ${highlight ? 'text-red-300 font-semibold' : mono ? 'text-slate-300 font-mono' : 'text-slate-300'}`}>
        {value}
        {highlight && <AlertTriangle size={10} className="inline ml-1 text-red-400" />}
      </span>
    </div>
  )
}

function SectionHeader({ title }) {
  return (
    <div className="pt-4 pb-2 first:pt-0">
      <p className="text-[10px] font-bold uppercase tracking-widest text-slate-600">{title}</p>
    </div>
  )
}

function VerdictBadge({ risk }) {
  const cfg = {
    safe:       { label: 'SAFE',       cls: 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300', icon: CheckCircle2 },
    suspicious: { label: 'SUSPICIOUS', cls: 'bg-amber-500/15 border-amber-500/30 text-amber-300',       icon: AlertTriangle },
    malicious:  { label: 'MALICIOUS',  cls: 'bg-red-500/15 border-red-500/30 text-red-300',             icon: AlertTriangle },
  }[risk] ?? { label: 'UNKNOWN', cls: 'bg-slate-700 border-slate-600 text-slate-400', icon: Minus }

  const Icon = cfg.icon
  return (
    <div className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl border ${cfg.cls} font-bold text-sm`}>
      <Icon size={15} />
      {cfg.label}
    </div>
  )
}

function SHAPBar({ name, value, maxVal = 1 }) {
  const pct = Math.min(100, Math.round((value / maxVal) * 100))
  const color = value > 0.7 ? '#ef4444' : value > 0.5 ? '#f59e0b' : '#60a5fa'
  return (
    <div className="mb-2.5">
      <div className="flex justify-between mb-1">
        <span className="text-xs text-slate-400">{name}</span>
        <span className="text-xs font-mono text-slate-400">{value.toFixed(2)}</span>
      </div>
      <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
        <motion.div
          className="h-full rounded-full"
          style={{ backgroundColor: color }}
          initial={{ width: 0 }}
          animate={{ width: `${pct}%` }}
          transition={{ duration: 0.6, ease: 'easeOut' }}
        />
      </div>
    </div>
  )
}

export default function PacketInspector({ packet, onClose }) {
  if (!packet) return null

  const isHighRisk = packet.risk === 'malicious'
  const isSuspicious = packet.risk === 'suspicious'

  const shapFeatures = [
    { name: 'Packet Entropy',    value: packet.entropy ?? 0.5 },
    { name: 'Request Frequency', value: Math.min(1, (packet.req_frequency ?? 50) / 340) },
    { name: 'Tunnel Probability',value: packet.tunnel_prob ?? 0.1 },
    { name: 'Query Length',      value: Math.min(1, (packet.query_length ?? 20) / 64) },
    { name: 'Timing Anomaly',    value: packet.timing_pattern === 'Periodic/Beaconing' ? 0.82 : 0.18 },
  ]

  return (
    <AnimatePresence>
      {packet && (
        <>
          {/* Backdrop */}
          <motion.div
            initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            className="fixed inset-0 bg-slate-950/70 z-40 backdrop-blur-sm"
            onClick={onClose}
          />

          {/* Drawer */}
          <motion.div
            initial={{ x: '100%' }} animate={{ x: 0 }} exit={{ x: '100%' }}
            transition={{ type: 'tween', duration: 0.25 }}
            className="fixed right-0 top-0 h-full w-full max-w-md bg-slate-900 border-l border-slate-800 z-50 flex flex-col shadow-2xl"
          >
            {/* Drawer header */}
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <div>
                <p className="text-sm font-semibold text-white">Packet Deep Inspection</p>
                <p className="text-[10px] text-slate-500 font-mono mt-0.5">ID #{packet.id}</p>
              </div>
              <button onClick={onClose} className="w-8 h-8 rounded-lg flex items-center justify-center hover:bg-slate-800 text-slate-400 hover:text-white transition-colors">
                <X size={15} />
              </button>
            </div>

            {/* Verdict */}
            <div className="px-5 pt-4 pb-3 border-b border-slate-800">
              <div className="flex items-center justify-between">
                <VerdictBadge risk={packet.risk} />
                <div className="text-right">
                  <p className="text-xs text-slate-500">Threat Score</p>
                  <p className={`text-2xl font-bold font-mono ${isHighRisk ? 'text-red-400' : isSuspicious ? 'text-amber-400' : 'text-emerald-400'}`}>
                    {packet.threat_score.toFixed(1)}
                  </p>
                </div>
              </div>
            </div>

            {/* Scrollable content */}
            <div className="flex-1 overflow-y-auto px-5 pb-6">
              {/* Network Details */}
              <SectionHeader title="Network Details" />
              <Row label="Source IP"       value={packet.source_ip}    highlight={isHighRisk} mono />
              <Row label="Destination IP"  value={packet.dest_ip ?? packet.destination} mono />
              <Row label="Destination"     value={packet.destination}  mono />
              <Row label="Protocol"        value={packet.protocol}     mono />
              <Row label="TLS Session"     value={packet.tls_session ?? 'N/A'} mono />
              <Row label="Packet Length"   value={`${packet.size ?? 0} bytes`} mono />

              {/* DNS Features */}
              <SectionHeader title="DNS / DoH Features" />
              <Row label="Entropy Score"      value={packet.entropy?.toFixed(3) ?? '—'}         highlight={packet.entropy > 0.75} mono />
              <Row label="Request Frequency"  value={`${packet.req_frequency ?? 0} req/min`}    highlight={packet.req_frequency > 200} mono />
              <Row label="Query Length"       value={`${packet.query_length ?? 0} chars`}       highlight={packet.query_length > 40} mono />
              <Row label="Timing Pattern"     value={packet.timing_pattern ?? 'Random'}         highlight={packet.timing_pattern === 'Periodic/Beaconing'} />
              <Row label="Tunnel Probability" value={`${((packet.tunnel_prob ?? 0) * 100).toFixed(1)}%`} highlight={packet.tunnel_prob > 0.6} mono />

              {/* ML Analysis */}
              <SectionHeader title="ML Analysis" />
              <Row label="Model Used"    value={packet.model ?? 'XGBoost'} />
              <Row label="Confidence"   value={`${packet.confidence ?? 0}%`} mono />
              <Row label="Traffic Type" value={packet.traffic_type ?? 'DoH'} />

              <div className="mt-4">
                <p className="text-xs text-slate-500 mb-3">SHAP Feature Contributions</p>
                {shapFeatures.map(f => <SHAPBar key={f.name} {...f} />)}
              </div>

              {/* Anomaly indicators */}
              {(isHighRisk || isSuspicious) && (
                <div className={`mt-4 p-4 rounded-xl border ${isHighRisk ? 'bg-red-500/6 border-red-500/20' : 'bg-amber-500/6 border-amber-500/20'}`}>
                  <p className={`text-xs font-semibold mb-2 ${isHighRisk ? 'text-red-300' : 'text-amber-300'}`}>
                    Anomaly Indicators
                  </p>
                  <ul className="space-y-1.5">
                    {[
                      packet.entropy > 0.75          && 'High payload entropy — consistent with encoded tunnel data',
                      packet.req_frequency > 200     && 'Abnormally high request frequency — exceeds 200 req/min baseline',
                      packet.tunnel_prob > 0.6       && `Tunnel probability ${(packet.tunnel_prob * 100).toFixed(0)}% — above 60% threshold`,
                      packet.timing_pattern === 'Periodic/Beaconing' && 'Periodic beaconing pattern — matches C2 communication profile',
                    ].filter(Boolean).map((msg, i) => (
                      <li key={i} className="flex gap-2 text-xs text-slate-400">
                        <AlertTriangle size={11} className={`${isHighRisk ? 'text-red-400' : 'text-amber-400'} shrink-0 mt-0.5`} />
                        {msg}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  )
}
