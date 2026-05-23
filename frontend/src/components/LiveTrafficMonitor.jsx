// src/components/LiveTrafficMonitor.jsx — Live packet table with clickable rows + chart
import { useMemo } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import { MousePointerClick, Info } from 'lucide-react'

const RISK_CONFIG = {
  safe:       { label: 'Safe',       cls: 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' },
  suspicious: { label: 'Suspicious', cls: 'bg-amber-500/10 text-amber-400 border border-amber-500/20'       },
  malicious:  { label: 'Malicious',  cls: 'bg-red-500/10 text-red-400 border border-red-500/20'             },
}

function RiskBadge({ risk }) {
  const cfg = RISK_CONFIG[risk] ?? RISK_CONFIG.safe
  return (
    <span className={`inline-block text-[10px] font-semibold uppercase tracking-wide px-2 py-0.5 rounded-full ${cfg.cls}`}>
      {cfg.label}
    </span>
  )
}

function CustomTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  return (
    <div className="bg-slate-900 border border-slate-700 rounded-lg p-3 text-xs shadow-xl">
      {payload.map(p => (
        <div key={p.dataKey} className="flex items-center gap-2 py-0.5">
          <span className="w-2 h-2 rounded-full" style={{ background: p.color }} />
          <span className="text-slate-300 capitalize">{p.name}:</span>
          <span className="text-white font-semibold">{p.value}</span>
        </div>
      ))}
    </div>
  )
}

export default function LiveTrafficMonitor({ packets, trafficHistory, onPacketClick }) {
  const chartData = useMemo(() =>
    trafficHistory.map(p => ({
      time: new Date(p.ts).toLocaleTimeString('en-US', { hour12: false }),
      benign: p.benign, suspicious: p.suspicious, malicious: p.malicious,
    })),
  [trafficHistory])

  return (
    <section id="traffic" className="py-8 px-6 max-w-screen-2xl mx-auto">
      <div className="mb-6 flex items-center justify-between flex-wrap gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Live Traffic Monitor</h2>
          <p className="text-slate-500 text-xs mt-1">
            Click any packet row to open Deep Inspection
          </p>
        </div>
        <div className="flex items-center gap-1.5 text-xs text-slate-500">
          <MousePointerClick size={12} />
          <span>Click row to inspect</span>
        </div>
      </div>

      {/* Packet table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden mb-6">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <span className="text-sm font-medium text-white">Live Packet Stream</span>
          <div className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
            <span className="text-xs text-emerald-400 font-medium">{packets.length} captured</span>
          </div>
        </div>
        <div className="overflow-auto" style={{ maxHeight: 340 }}>
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 sticky top-0 bg-slate-900">
                <th className="text-left px-4 py-2.5 font-medium">Time</th>
                <th className="text-left px-4 py-2.5 font-medium">Source IP</th>
                <th className="text-left px-4 py-2.5 font-medium hidden md:table-cell">Destination</th>
                <th className="text-left px-4 py-2.5 font-medium">Type</th>
                <th className="text-left px-4 py-2.5 font-medium">Score</th>
                <th className="text-left px-4 py-2.5 font-medium">Risk</th>
              </tr>
            </thead>
            <tbody>
              <AnimatePresence initial={false}>
                {packets.slice(0, 25).map(pkt => (
                  <motion.tr
                    key={pkt.id}
                    initial={{ opacity: 0, backgroundColor: 'rgba(59,130,246,0.07)' }}
                    animate={{ opacity: 1, backgroundColor: 'transparent' }}
                    transition={{ duration: 0.5 }}
                    onClick={() => onPacketClick(pkt)}
                    className="border-b border-slate-800/50 hover:bg-slate-800/50 cursor-pointer transition-colors group"
                  >
                    <td className="px-4 py-2.5 text-slate-500 font-mono whitespace-nowrap">
                      {new Date(pkt.timestamp).toLocaleTimeString('en-US', { hour12: false })}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300 group-hover:text-white transition-colors">{pkt.source_ip}</td>
                    <td className="px-4 py-2.5 text-slate-400 font-mono hidden md:table-cell truncate max-w-[140px]">{pkt.destination}</td>
                    <td className="px-4 py-2.5">
                      <span className="px-2 py-0.5 rounded-md bg-blue-500/8 border border-blue-500/15 text-blue-400 text-[10px] font-medium uppercase">
                        {pkt.traffic_type}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">{pkt.threat_score.toFixed(1)}</td>
                    <td className="px-4 py-2.5"><RiskBadge risk={pkt.risk} /></td>
                  </motion.tr>
                ))}
              </AnimatePresence>
            </tbody>
          </table>
        </div>
      </div>

      {/* Traffic chart */}
      <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
        <div className="flex items-center justify-between mb-5 flex-wrap gap-3">
          <div>
            <h3 className="text-sm font-medium text-white">Traffic Classification Timeline</h3>
            <p className="text-slate-500 text-xs mt-0.5">ML-classified packets per interval</p>
          </div>
          <div className="flex gap-4 text-xs">
            {[{ label: 'Benign', color: '#10b981' }, { label: 'Suspicious', color: '#f59e0b' }, { label: 'Malicious', color: '#ef4444' }].map(l => (
              <div key={l.label} className="flex items-center gap-1.5">
                <span className="w-3 h-0.5 rounded" style={{ background: l.color }} />
                <span className="text-slate-400">{l.label}</span>
              </div>
            ))}
          </div>
        </div>
        <ResponsiveContainer width="100%" height={200}>
          <LineChart data={chartData} margin={{ top: 5, right: 10, left: -20, bottom: 5 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
            <XAxis dataKey="time" tick={{ fill: '#64748b', fontSize: 10 }} tickLine={false} axisLine={false} interval="preserveStartEnd" />
            <YAxis tick={{ fill: '#64748b', fontSize: 10 }} tickLine={false} axisLine={false} />
            <Tooltip content={<CustomTooltip />} />
            <Line type="monotone" dataKey="benign"     stroke="#10b981" strokeWidth={2}   dot={false} name="Benign"     />
            <Line type="monotone" dataKey="suspicious" stroke="#f59e0b" strokeWidth={1.5} dot={false} name="Suspicious" strokeDasharray="4 2" />
            <Line type="monotone" dataKey="malicious"  stroke="#ef4444" strokeWidth={1.5} dot={false} name="Malicious"  />
          </LineChart>
        </ResponsiveContainer>
      </div>
    </section>
  )
}
