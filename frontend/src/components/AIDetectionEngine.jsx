// src/components/AIDetectionIntervention.jsx — AI Detection & Intervention section
import { motion } from 'framer-motion'
import { BrainCircuit, Clock, CheckCircle2, AlertTriangle, Loader2, TerminalSquare } from 'lucide-react'
import { ML_MODELS, SHAP_FEATURES } from '../lib/constants'

// SVG arc threat meter
function ThreatMeter({ score }) {
  const clamp = Math.min(100, Math.max(0, score))
  const level = clamp < 30 ? 'safe' : clamp < 70 ? 'suspicious' : 'malicious'
  const cfg = {
    safe:       { color: '#10b981', label: 'SAFE',       labelCls: 'text-emerald-400' },
    suspicious: { color: '#f59e0b', label: 'SUSPICIOUS',  labelCls: 'text-amber-400'   },
    malicious:  { color: '#ef4444', label: 'MALICIOUS',   labelCls: 'text-red-400'     },
  }[level]

  const r = 48
  const circ = Math.PI * r
  const offset = circ - (clamp / 100) * circ

  return (
    <div className="flex flex-col items-center justify-center p-5">
      <p className="text-xs text-slate-500 mb-4 font-medium uppercase tracking-wide">Live Threat Score</p>
      <div className="relative w-40 h-24">
        <svg viewBox="0 0 120 72" className="w-full h-full">
          <path d="M10 62 A50 50 0 0 1 110 62" fill="none" stroke="#1e293b" strokeWidth="10" strokeLinecap="round" />
          <path d="M10 62 A50 50 0 0 1 110 62" fill="none" stroke={cfg.color} strokeWidth="10"
            strokeLinecap="round" strokeDasharray={`${circ}`} strokeDashoffset={offset}
            style={{ transition: 'stroke-dashoffset 0.5s ease, stroke 0.3s ease' }} />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-end pb-1">
          <span className="text-2xl font-bold font-mono text-white">{clamp.toFixed(0)}</span>
          <span className={`text-[9px] font-bold uppercase tracking-widest ${cfg.labelCls}`}>{cfg.label}</span>
        </div>
      </div>
      <div className="flex gap-5 mt-3 text-[10px] text-slate-600 font-mono">
        <span>0 Safe</span><span>30 Susp.</span><span>70 Malic.</span>
      </div>
    </div>
  )
}

function ModelCard({ model, isActive }) {
  return (
    <div className={`rounded-xl border p-4 transition-all ${isActive ? 'border-blue-500/35 bg-blue-500/6 ring-1 ring-blue-500/20' : 'border-slate-800 bg-slate-900/60'}`}>
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <BrainCircuit size={13} className={isActive ? 'text-blue-400' : 'text-slate-600'} />
          <span className="text-xs font-semibold text-white">{model.name}</span>
        </div>
        <div className="flex items-center gap-1.5">
          {model.status === 'active' && isActive
            ? <Loader2 size={10} className="text-blue-400 animate-spin" />
            : <span className={`w-1.5 h-1.5 rounded-full ${model.status === 'active' ? 'bg-emerald-500' : 'bg-slate-600'}`} />
          }
          <span className={`text-[10px] font-bold uppercase ${model.status === 'active' ? (isActive ? 'text-blue-400' : 'text-emerald-400') : 'text-slate-500'}`}>
            {isActive ? 'inferring' : model.status}
          </span>
        </div>
      </div>
      <div className="space-y-2">
        <div>
          <div className="flex justify-between mb-1 text-xs">
            <span className="text-slate-500 flex items-center gap-1"><CheckCircle2 size={9} /> Confidence</span>
            <span className="text-white font-mono">{model.confidence}%</span>
          </div>
          <div className="h-1 bg-slate-800 rounded-full overflow-hidden">
            <div className={`h-full rounded-full transition-all ${isActive ? 'bg-blue-500' : 'bg-slate-700'}`} style={{ width: `${model.confidence}%` }} />
          </div>
        </div>
        <div className="flex items-center justify-between text-xs text-slate-500">
          <span className="flex items-center gap-1"><Clock size={9} /> Latency</span>
          <span className="font-mono">{model.latency}ms</span>
        </div>
      </div>
    </div>
  )
}

export default function AIDetectionIntervention({ currentThreatScore, activeModel, interventionLog }) {
  const flaggedReasons = [
    { label: 'High Packet Entropy',          detail: 'Score 0.87 — consistent with encoded tunnel payload' },
    { label: 'Suspicious Request Frequency', detail: '340 req/min — 8× baseline for this source IP' },
    { label: 'Tunnel-like Timing Pattern',   detail: 'Beaconing at 120s intervals — matches C2 profile' },
    { label: 'Payload Irregularities',       detail: 'TXT record 512B — atypical for legitimate DNS' },
  ]

  return (
    <section id="detection" className="py-8 px-6 max-w-screen-2xl mx-auto">
      <div className="mb-6">
        <h2 className="text-lg font-semibold text-white">AI Detection & Intervention</h2>
        <p className="text-slate-500 text-xs mt-1">Live ensemble ML inference with autonomous intervention capability</p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">

        {/* Models */}
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
          <h3 className="text-sm font-medium text-white mb-4">Active Model Ensemble</h3>
          <div className="space-y-3">
            {ML_MODELS.map(m => (
              <ModelCard key={m.id} model={m} isActive={activeModel === m.name && currentThreatScore > 50} />
            ))}
          </div>
        </div>

        {/* Center: Threat meter + Why flagged */}
        <div className="flex flex-col gap-5">
          <div className="rounded-xl border border-slate-800 bg-slate-900">
            <ThreatMeter score={currentThreatScore} />
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-5 flex-1">
            <h3 className="text-sm font-medium text-white mb-1">Why Was This Flagged?</h3>
            <p className="text-slate-500 text-xs mb-3">Evidence from most recent detection event</p>
            <div className="space-y-2.5">
              {flaggedReasons.map((r, i) => (
                <div key={i} className="flex gap-2.5 p-2.5 rounded-lg bg-red-500/5 border border-red-500/12">
                  <div className="w-1 h-1 rounded-full bg-red-400 mt-1.5 shrink-0" />
                  <div>
                    <p className="text-xs font-medium text-red-300">{r.label}</p>
                    <p className="text-[10px] text-slate-500 mt-0.5">{r.detail}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Intervention log console */}
        <div className="rounded-xl border border-slate-800 bg-slate-900 flex flex-col overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center gap-2">
            <TerminalSquare size={13} className="text-emerald-400" />
            <span className="text-sm font-medium text-white">AI Intervention Log</span>
          </div>
          <div className="flex-1 p-4 font-mono text-xs overflow-y-auto min-h-[260px] bg-slate-950/50">
            {interventionLog.length === 0 ? (
              <div className="text-slate-600 text-xs">
                <span className="text-emerald-500">$</span> Awaiting detection event...
              </div>
            ) : (
              <div className="space-y-2">
                {[...interventionLog].reverse().map((log, i) => {
                  const isNew = i === interventionLog.length - 1
                  const color = log.stage >= 4 ? 'text-emerald-400' : log.stage >= 3 ? 'text-red-400' : 'text-slate-300'
                  return (
                    <div key={log.id} className="flex gap-2">
                      <span className="text-slate-600 shrink-0">
                        [{new Date(log.ts).toLocaleTimeString('en-US', { hour12: false })}]
                      </span>
                      <span className={color}>{log.msg}</span>
                    </div>
                  )
                })}
                <div className="flex gap-2">
                  <span className="text-slate-600">&gt;</span>
                  <span className="text-emerald-500 animate-pulse">_</span>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  )
}
