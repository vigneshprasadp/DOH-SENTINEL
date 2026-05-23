// src/components/AlertCenter.jsx — Live Threat Logs with attack type field
import { motion, AnimatePresence } from 'framer-motion'
import { AlertTriangle, CheckCircle2, Filter } from 'lucide-react'

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', icon: AlertTriangle, color: 'text-red-400',     bg: 'bg-red-500/6',     border: 'border-red-500/18'     },
  high:     { label: 'High',     icon: AlertTriangle, color: 'text-amber-400',   bg: 'bg-amber-500/6',   border: 'border-amber-500/18'   },
  low:      { label: 'Low',      icon: CheckCircle2,  color: 'text-emerald-400', bg: 'bg-emerald-500/6', border: 'border-emerald-500/18' },
}

function AlertCard({ alert }) {
  const cfg = SEVERITY_CONFIG[alert.severity] ?? SEVERITY_CONFIG.low
  const SevIcon = cfg.icon
  const ts = new Date(alert.time).toLocaleString('en-US', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  })

  return (
    <motion.div
      layout
      initial={{ opacity: 0, y: -6 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, height: 0, marginBottom: 0 }}
      className={`rounded-xl border p-4 ${cfg.bg} ${cfg.border}`}
    >
      {/* Top row */}
      <div className="flex items-start justify-between gap-4 mb-3">
        <div className="flex items-center gap-2">
          <SevIcon size={14} className={`${cfg.color} shrink-0`} />
          <span className={`text-xs font-bold uppercase tracking-wide ${cfg.color}`}>{cfg.label}</span>
          <span className="text-slate-600 text-xs">·</span>
          <span className="text-slate-400 text-xs font-mono">{alert.source_ip}</span>
        </div>
        <div className="text-right shrink-0">
          <p className="text-xs text-slate-600">Score</p>
          <p className={`text-xl font-bold font-mono ${cfg.color}`}>{Number(alert.threat_score).toFixed(1)}</p>
        </div>
      </div>

      {/* Attack type */}
      <div className="mb-3">
        <span className={`text-[10px] font-semibold uppercase tracking-wide px-2 py-0.5 rounded-md border ${cfg.bg} ${cfg.border} ${cfg.color}`}>
          {alert.attack_type ?? 'DoH Tunnel'}
        </span>
      </div>

      {/* Detail grid */}
      <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
        <div><span className="text-slate-600">ML Model</span><span className="ml-2 text-slate-300">{alert.model}</span></div>
        <div><span className="text-slate-600">Action</span><span className="ml-2 text-slate-300">{alert.action}</span></div>
        <div className="col-span-2"><span className="text-slate-600">Detected</span><span className="ml-2 text-slate-400 font-mono text-[10px]">{ts}</span></div>
      </div>
    </motion.div>
  )
}

const FILTER_TABS = [
  { id: 'all',        label: 'All'        },
  { id: 'safe',       label: 'Safe'       },
  { id: 'suspicious', label: 'Suspicious' },
  { id: 'critical',   label: 'Critical'   },
]

export default function AlertCenter({ alerts, filteredAlerts, alertFilter, setAlertFilter }) {
  const counts = {
    all:        alerts.length,
    safe:       alerts.filter(a => a.risk === 'safe').length,
    suspicious: alerts.filter(a => a.risk === 'suspicious').length,
    critical:   alerts.filter(a => a.risk === 'malicious').length,
  }

  return (
    <section id="alerts" className="py-8 px-6 max-w-screen-2xl mx-auto">
      <div className="mb-6 flex items-center justify-between flex-wrap gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Live Threat Logs</h2>
          <p className="text-slate-500 text-xs mt-1">Real-time ML detection alerts with attack type, model attribution, and response actions</p>
        </div>
        <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-xl p-1">
          <Filter size={12} className="text-slate-600 ml-2" />
          {FILTER_TABS.map(tab => (
            <button
              key={tab.id}
              onClick={() => setAlertFilter(tab.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                alertFilter === tab.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
              <span className="ml-1.5 text-[10px] opacity-60">{counts[tab.id]}</span>
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        <AnimatePresence mode="popLayout">
          {filteredAlerts.slice(0, 15).map(alert => (
            <AlertCard key={alert.id} alert={alert} />
          ))}
        </AnimatePresence>
        {filteredAlerts.length === 0 && (
          <div className="col-span-full text-center py-16 text-slate-600 text-sm">
            No alerts match the current filter.
          </div>
        )}
      </div>
    </section>
  )
}
