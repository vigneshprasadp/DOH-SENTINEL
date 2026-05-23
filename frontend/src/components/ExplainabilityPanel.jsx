// src/components/ExplainabilityPanel.jsx — Explainable AI section with Human vs AI comparison
import { motion } from 'framer-motion'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts'
import { SHAP_FEATURES } from '../lib/constants'
import { User, BrainCircuit, Clock, Zap } from 'lucide-react'

function CustomTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const { name, value, description } = payload[0].payload
  return (
    <div className="bg-slate-900 border border-slate-700 rounded-lg p-3 text-xs shadow-xl max-w-xs">
      <p className="text-white font-semibold mb-1">{name}</p>
      <p className="text-slate-400 mb-2">{description}</p>
      <p className="text-blue-400 font-mono font-bold">SHAP: {value.toFixed(3)}</p>
    </div>
  )
}

const barColor = v => v > 0.7 ? '#ef4444' : v > 0.5 ? '#f59e0b' : v > 0.35 ? '#60a5fa' : '#64748b'

export default function ExplainabilityPanel() {
  const chartData = SHAP_FEATURES.map(f => ({ name: f.name, value: f.value, description: f.description }))

  return (
    <section id="explainability" className="py-8 px-6 max-w-screen-2xl mx-auto">
      <div className="mb-6">
        <h2 className="text-lg font-semibold text-white">How the AI Thinks</h2>
        <p className="text-slate-500 text-xs mt-1">
          SHAP values reveal which network features most influenced the threat classification
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">

        {/* SHAP Bar Chart */}
        <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-slate-900 p-5">
          <h3 className="text-sm font-medium text-white mb-1">SHAP Feature Importance</h3>
          <p className="text-slate-500 text-xs mb-5">
            Higher values = stronger influence on the malicious classification
          </p>
          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={chartData} layout="vertical" margin={{ top: 0, right: 16, left: 0, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
              <XAxis type="number" domain={[0, 1]} tick={{ fill: '#64748b', fontSize: 10 }} tickLine={false} axisLine={false} />
              <YAxis type="category" dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} tickLine={false} axisLine={false} width={155} />
              <Tooltip content={<CustomTooltip />} cursor={{ fill: '#1e293b' }} />
              <Bar dataKey="value" radius={[0, 4, 4, 0]}>
                {chartData.map((entry, i) => <Cell key={i} fill={barColor(entry.value)} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>

          {/* AI Decision Explanation */}
          <div className="mt-5 p-4 rounded-xl bg-blue-500/5 border border-blue-500/15">
            <p className="text-xs font-semibold text-blue-300 mb-2">AI Decision Explanation</p>
            <p className="text-xs text-slate-400 leading-relaxed">
              Traffic was flagged due to{' '}
              <span className="text-red-300 font-medium">unusually high payload entropy (0.87)</span>,
              {' '}<span className="text-amber-300 font-medium">repeated encrypted DNS requests at 340 req/min</span>,
              {' '}and <span className="text-amber-300 font-medium">tunnel-like beaconing behavior</span> at fixed 120-second intervals.
              The ensemble of ML models reached{' '}
              <span className="text-emerald-300 font-medium">94.7% consensus on a malicious DoH tunnel classification</span>.
            </p>
          </div>
        </div>

        {/* Human vs AI comparison */}
        <div className="flex flex-col gap-5">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
            <h3 className="text-sm font-medium text-white mb-4">Human vs AI Analysis</h3>

            {/* Human side */}
            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700 mb-3">
              <div className="flex items-center gap-2 mb-3">
                <div className="w-7 h-7 rounded-lg bg-slate-700 flex items-center justify-center">
                  <User size={13} className="text-slate-400" />
                </div>
                <span className="text-xs font-semibold text-slate-300">Human Analyst</span>
              </div>
              <ul className="space-y-1.5 text-xs text-slate-500 mb-3">
                <li className="flex gap-2"><span className="text-slate-700">•</span> Manual packet inspection required</li>
                <li className="flex gap-2"><span className="text-slate-700">•</span> Encrypted traffic is opaque without tools</li>
                <li className="flex gap-2"><span className="text-slate-700">•</span> DoH tunnels bypass standard DPI</li>
                <li className="flex gap-2"><span className="text-slate-700">•</span> Pattern recognition is slow and error-prone</li>
              </ul>
              <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-amber-500/8 border border-amber-500/15">
                <Clock size={12} className="text-amber-400" />
                <span className="text-xs text-amber-300 font-semibold">Detection Time: ~15 minutes</span>
              </div>
            </div>

            {/* AI side */}
            <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/15">
              <div className="flex items-center gap-2 mb-3">
                <div className="w-7 h-7 rounded-lg bg-emerald-500/15 flex items-center justify-center">
                  <BrainCircuit size={13} className="text-emerald-400" />
                </div>
                <span className="text-xs font-semibold text-emerald-300">DoH Sentinel AI</span>
              </div>
              <ul className="space-y-1.5 text-xs text-slate-400 mb-3">
                <li className="flex gap-2"><span className="text-emerald-600">•</span> Statistical pattern recognition at scale</li>
                <li className="flex gap-2"><span className="text-emerald-600">•</span> Entropy & frequency analysis in real time</li>
                <li className="flex gap-2"><span className="text-emerald-600">•</span> Tunnel-specific feature signatures</li>
                <li className="flex gap-2"><span className="text-emerald-600">•</span> Ensemble ML — resistant to evasion</li>
              </ul>
              <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-emerald-500/8 border border-emerald-500/15">
                <Zap size={12} className="text-emerald-400" />
                <span className="text-xs text-emerald-300 font-semibold">Detection Time: ~1.2 seconds</span>
              </div>
            </div>
          </div>

          {/* Feature legend */}
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
            <h3 className="text-xs font-medium text-slate-400 uppercase tracking-wide mb-3">Impact Legend</h3>
            <div className="space-y-2">
              {[
                { label: 'High Impact (>0.70)',    color: '#ef4444' },
                { label: 'Moderate (0.50–0.70)',   color: '#f59e0b' },
                { label: 'Low (0.35–0.50)',         color: '#60a5fa' },
                { label: 'Minimal (<0.35)',         color: '#64748b' },
              ].map(item => (
                <div key={item.label} className="flex items-center gap-2.5 text-xs text-slate-400">
                  <span className="w-3 h-2 rounded-sm shrink-0" style={{ background: item.color }} />
                  {item.label}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
