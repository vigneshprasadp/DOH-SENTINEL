// src/components/HeroDashboard.jsx — System Overview Section
import { motion } from 'framer-motion'
import { PackageOpen, ShieldAlert, BrainCircuit, ShieldCheck } from 'lucide-react'

function MetricCard({ icon: Icon, label, value, unit, colorClass, borderClass, bgClass, pulse }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className={`relative rounded-xl border ${borderClass} ${bgClass} p-5 hover:border-opacity-60 transition-colors`}
    >
      <div className="flex items-start justify-between mb-3">
        <div className={`w-8 h-8 rounded-lg ${bgClass} border ${borderClass} flex items-center justify-center`}>
          <Icon size={15} className={colorClass} />
        </div>
        {pulse && (
          <span className={`flex items-center gap-1 text-[10px] font-semibold ${colorClass}`}>
            <span className={`w-1.5 h-1.5 rounded-full animate-pulse`} style={{ background: 'currentColor' }} />
            Live
          </span>
        )}
      </div>
      <div className="text-2xl font-bold text-white font-mono tracking-tight">
        {value}
        {unit && <span className="text-sm font-normal text-slate-500 ml-1">{unit}</span>}
      </div>
      <div className="text-xs text-slate-500 mt-1">{label}</div>
    </motion.div>
  )
}

export default function HeroDashboard({ metrics }) {
  const cards = [
    {
      icon: PackageOpen, label: 'Packets Monitored',
      value: metrics.packetsMonitored.toLocaleString(),
      colorClass: 'text-blue-400', borderClass: 'border-blue-500/20', bgClass: 'bg-blue-500/8', pulse: true,
    },
    {
      icon: ShieldAlert, label: 'Active Threats',
      value: metrics.activeThreats.toLocaleString(),
      colorClass: 'text-red-400', borderClass: 'border-red-500/20', bgClass: 'bg-red-500/8', pulse: true,
    },
    {
      icon: BrainCircuit, label: 'AI Confidence',
      value: `${metrics.aiConfidence}`, unit: '%',
      colorClass: 'text-emerald-400', borderClass: 'border-emerald-500/20', bgClass: 'bg-emerald-500/8', pulse: false,
    },
    {
      icon: ShieldCheck, label: 'Defense Status',
      value: metrics.defenseStatus === 'active' ? 'Active' : 'Standby',
      colorClass: 'text-emerald-400', borderClass: 'border-emerald-500/20', bgClass: 'bg-emerald-500/8', pulse: true,
    },
  ]

  return (
    <section id="overview" className="py-12 px-6 max-w-screen-2xl mx-auto">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
        {/* Left */}
        <motion.div initial={{ opacity: 0, x: -12 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.4 }}>
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full border border-blue-500/25 bg-blue-500/8 mb-5">
            <span className="w-1.5 h-1.5 rounded-full bg-blue-400 animate-pulse" />
            <span className="text-blue-400 text-xs font-medium">Autonomous Defense Platform — Online</span>
          </div>
          <h1 className="text-4xl font-bold text-white tracking-tight leading-tight mb-3">
            DoH Sentinel
          </h1>
          <p className="text-blue-400 font-semibold text-lg mb-4">
            AI-Powered DNS-over-HTTPS Threat Detection & Autonomous Defense
          </p>
          <p className="text-slate-400 text-sm leading-relaxed max-w-lg">
            Real-time encrypted traffic analysis, machine learning–based threat detection,
            explainable AI reasoning, and automated cyber intervention for malicious DoH tunnels.
            Designed for enterprise Security Operations Centers.
          </p>
          <div className="mt-6 flex flex-wrap gap-2">
            {['Random Forest','XGBoost','LightGBM','Neural Network','SHAP Explainability','WebSocket Streaming'].map(tag => (
              <span key={tag} className="text-xs px-2.5 py-1 rounded-md bg-slate-800 border border-slate-700 text-slate-400 font-medium">
                {tag}
              </span>
            ))}
          </div>
        </motion.div>

        {/* Right — metric cards */}
        <div className="grid grid-cols-2 gap-4">
          {cards.map((c, i) => (
            <MetricCard key={c.label} {...c} />
          ))}
        </div>
      </div>
    </section>
  )
}
