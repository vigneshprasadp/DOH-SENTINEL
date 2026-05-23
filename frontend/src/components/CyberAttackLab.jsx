// src/components/CyberAttackLab.jsx — THE MAIN FEATURE: Split-screen cyber attack simulation
import { useRef, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Play, Square, Zap, Database, Radio, ChevronRight,
         Shield, CheckCircle2, Loader2, AlertTriangle, Lock } from 'lucide-react'

const ATTACK_BUTTONS = [
  { type: 'stealth', label: 'Start Stealth Tunnel',     desc: 'Low-rate covert DoH exfiltration', color: 'border-amber-500/40 text-amber-300 hover:bg-amber-500/8',  icon: Radio     },
  { type: 'burst',   label: 'Start Burst Attack',        desc: 'High-frequency DNS flood',         color: 'border-red-500/40 text-red-300 hover:bg-red-500/8',         icon: Zap       },
  { type: 'exfil',   label: 'Start Data Exfiltration',   desc: 'Payload hidden in TXT records',    color: 'border-blue-500/40 text-blue-300 hover:bg-blue-500/8',      icon: Database  },
]

const DEFENSE_STEPS = [
  { label: 'Packet Captured',      icon: Shield,         color: 'text-blue-400',    detail: 'Raw frame intercepted on eth0' },
  { label: 'Feature Extracted',    icon: Zap,            color: 'text-blue-400',    detail: '22 statistical features computed' },
  { label: 'Entropy Analyzed',     icon: AlertTriangle,  color: 'text-amber-400',   detail: 'Score 0.91 — exceeds 0.75 threshold' },
  { label: 'ML Inference Complete', icon: CheckCircle2,  color: 'text-emerald-400', detail: 'XGBoost: 94.7% malicious confidence' },
  { label: 'Threat Classified',    icon: AlertTriangle,  color: 'text-red-400',     detail: 'CRITICAL — DoH tunnel confirmed' },
  { label: 'Tunnel Blocked',       icon: Lock,           color: 'text-emerald-400', detail: 'Session terminated — IP isolated' },
]

// Intensity meter bar
function IntensityMeter({ value, active }) {
  const segments = 12
  const filled   = Math.round((value / 100) * segments)
  const color    = value < 40 ? '#10b981' : value < 75 ? '#f59e0b' : '#ef4444'
  return (
    <div>
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-xs text-slate-500">Attack Intensity</span>
        <span className="text-xs font-mono font-bold" style={{ color }}>{value.toFixed(0)}%</span>
      </div>
      <div className="flex gap-1">
        {Array.from({ length: segments }, (_, i) => (
          <div
            key={i}
            className="flex-1 h-2 rounded-sm transition-all duration-300"
            style={{ background: i < filled ? color : '#1e293b' }}
          />
        ))}
      </div>
    </div>
  )
}

export default function CyberAttackLab({ attackActive, attackType, attackLogs, attackIntensity, defenseStage, interventionLog, startAttack, stopAttack }) {
  const logRef = useRef(null)
  const defenseRef = useRef(null)

  // Auto-scroll attack logs
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = 0
  }, [attackLogs.length])

  const getAttackTypeLabel = () => {
    if (!attackType) return ''
    return { stealth: 'STEALTH TUNNEL', burst: 'BURST FLOOD', exfil: 'DATA EXFILTRATION' }[attackType] || ''
  }

  return (
    <section id="attack-lab" className="py-8 px-6 max-w-screen-2xl mx-auto">
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-1">
          <h2 className="text-lg font-semibold text-white">Live Cyber Attack Lab</h2>
          {attackActive && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-red-500/10 border border-red-500/25 text-red-400 text-xs font-bold">
              <span className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse" />
              {getAttackTypeLabel()} ACTIVE
            </span>
          )}
        </div>
        <p className="text-slate-500 text-xs">
          Real-time attack simulation with AI-powered autonomous detection and response
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">

        {/* ── LEFT: Attacker Activity Panel ────────────────────── */}
        <div className="rounded-xl border border-slate-800 bg-slate-900 flex flex-col overflow-hidden">
          {/* Header */}
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between bg-red-500/4">
            <div className="flex items-center gap-2.5">
              <div className="w-2 h-2 rounded-full bg-red-500" />
              <span className="text-sm font-semibold text-red-300">Attacker Activity</span>
            </div>
            {attackActive && (
              <span className="text-xs font-mono text-red-400 animate-pulse">● TRANSMITTING</span>
            )}
          </div>

          {/* Attack buttons */}
          <div className="px-5 py-4 border-b border-slate-800 space-y-2">
            <div className="grid grid-cols-1 gap-2">
              {ATTACK_BUTTONS.map(btn => {
                const BtnIcon = btn.icon
                const isThisActive = attackActive && attackType === btn.type
                return (
                  <button
                    key={btn.type}
                    onClick={() => startAttack(btn.type)}
                    disabled={attackActive}
                    className={`flex items-center gap-3 px-4 py-3 rounded-lg border text-left transition-all ${btn.color} ${
                      isThisActive ? 'ring-1 ring-current' : 'disabled:opacity-35 disabled:cursor-not-allowed'
                    }`}
                  >
                    {isThisActive
                      ? <Loader2 size={14} className="animate-spin shrink-0" />
                      : <BtnIcon  size={14} className="shrink-0" />
                    }
                    <div>
                      <p className="text-xs font-semibold">{btn.label}</p>
                      <p className="text-[10px] opacity-60">{btn.desc}</p>
                    </div>
                    {!attackActive && <ChevronRight size={12} className="ml-auto opacity-40" />}
                  </button>
                )
              })}
            </div>
            {attackActive && (
              <button
                onClick={stopAttack}
                className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg border border-slate-600 text-slate-300 hover:bg-slate-800 transition-colors text-xs font-semibold"
              >
                <Square size={12} /> Stop Attack
              </button>
            )}
          </div>

          {/* Intensity meter */}
          <div className="px-5 py-4 border-b border-slate-800">
            <IntensityMeter value={attackIntensity} active={attackActive} />
          </div>

          {/* Attack log feed */}
          <div className="flex-1 px-5 py-3 overflow-y-auto min-h-[200px] max-h-[280px]" ref={logRef}>
            {attackLogs.length === 0 ? (
              <div className="flex items-center justify-center h-full text-slate-600 text-xs">
                Select an attack type to begin simulation
              </div>
            ) : (
              <AnimatePresence initial={false}>
                {attackLogs.map(log => (
                  <motion.div
                    key={log.id}
                    initial={{ opacity: 0, x: -8 }}
                    animate={{ opacity: 1, x: 0 }}
                    className="flex items-start gap-2.5 mb-2.5"
                  >
                    <span className="text-[10px] font-mono text-slate-600 shrink-0 mt-0.5">
                      {new Date(log.ts).toLocaleTimeString('en-US', { hour12: false })}
                    </span>
                    <span className="text-red-400 text-[10px] mt-0.5 shrink-0">▶</span>
                    <span className="text-xs text-red-200">{log.msg}</span>
                  </motion.div>
                ))}
              </AnimatePresence>
            )}
          </div>
        </div>

        {/* ── RIGHT: AI Defense Panel ───────────────────────────── */}
        <div className="rounded-xl border border-slate-800 bg-slate-900 flex flex-col overflow-hidden">
          {/* Header */}
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between bg-emerald-500/4">
            <div className="flex items-center gap-2.5">
              <div className={`w-2 h-2 rounded-full ${defenseStage >= 0 ? 'bg-emerald-500 animate-pulse' : 'bg-slate-600'}`} />
              <span className="text-sm font-semibold text-emerald-300">AI Defense System</span>
            </div>
            {defenseStage >= 0 && (
              <span className="text-xs font-mono text-emerald-400">● INTERCEPTING</span>
            )}
          </div>

          {/* Detection workflow steps */}
          <div className="px-5 py-4 border-b border-slate-800">
            <p className="text-xs text-slate-600 mb-3 font-medium uppercase tracking-wide">Detection Pipeline</p>
            <div className="grid grid-cols-2 gap-2">
              {DEFENSE_STEPS.map((step, i) => {
                const StepIcon = step.icon
                const done    = defenseStage > i
                const active  = defenseStage === i
                const pending = defenseStage < i
                return (
                  <motion.div
                    key={step.label}
                    animate={done ? { opacity: 1 } : active ? { opacity: 1 } : { opacity: 0.35 }}
                    className={`flex items-start gap-2.5 p-3 rounded-lg border transition-all ${
                      done   ? 'border-emerald-500/25 bg-emerald-500/5' :
                      active ? 'border-blue-500/30 bg-blue-500/8 ring-1 ring-blue-500/20' :
                               'border-slate-800 bg-slate-800/30'
                    }`}
                  >
                    <div className={`w-6 h-6 rounded-md flex items-center justify-center shrink-0 ${
                      done   ? 'bg-emerald-500/15' :
                      active ? 'bg-blue-500/15' :
                               'bg-slate-800'
                    }`}>
                      {active
                        ? <Loader2 size={11} className="text-blue-400 animate-spin" />
                        : <StepIcon size={11} className={done ? 'text-emerald-400' : step.color} />
                      }
                    </div>
                    <div>
                      <p className={`text-[11px] font-semibold leading-tight ${done ? 'text-emerald-300' : active ? 'text-white' : 'text-slate-500'}`}>
                        {step.label}
                      </p>
                      {(done || active) && (
                        <p className="text-[10px] text-slate-500 mt-0.5 leading-tight">{step.detail}</p>
                      )}
                    </div>
                  </motion.div>
                )
              })}
            </div>
          </div>

          {/* Live intervention log */}
          <div className="flex-1 px-5 py-3 overflow-y-auto min-h-[200px] max-h-[260px]">
            <p className="text-xs text-slate-600 mb-3 font-medium uppercase tracking-wide">Intervention Log</p>
            {interventionLog.length === 0 ? (
              <div className="flex items-center justify-center h-20 text-slate-600 text-xs">
                Waiting for attack event…
              </div>
            ) : (
              <AnimatePresence initial={false}>
                {interventionLog.map((log, i) => {
                  const isLast = i === 0
                  return (
                    <motion.div
                      key={log.id}
                      initial={{ opacity: 0, x: 8 }}
                      animate={{ opacity: 1, x: 0 }}
                      className="flex items-start gap-2.5 mb-2.5"
                    >
                      <span className="text-[10px] font-mono text-slate-600 shrink-0 mt-0.5">
                        {new Date(log.ts).toLocaleTimeString('en-US', { hour12: false })}
                      </span>
                      <span className={`text-[10px] mt-0.5 shrink-0 ${isLast ? 'text-emerald-400' : 'text-slate-600'}`}>◆</span>
                      <span className={`text-xs ${isLast ? 'text-emerald-200' : 'text-slate-400'}`}>{log.msg}</span>
                    </motion.div>
                  )
                })}
              </AnimatePresence>
            )}
          </div>
        </div>
      </div>
    </section>
  )
}
