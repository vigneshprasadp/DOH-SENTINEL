// src/components/AutonomousResponseCenter.jsx
import { motion, AnimatePresence } from 'framer-motion'
import { Shield, Zap, CheckCircle2, Loader2, Lock, Bell, Database, ShieldAlert, Activity, ToggleLeft, ToggleRight } from 'lucide-react'

const PIPELINE_STEPS = [
  { label: 'Packet Captured',    icon: Shield,      detail: 'Raw DoH frame intercepted on eth0'                  },
  { label: 'Feature Extraction', icon: Zap,         detail: '22 flow-level features computed in <0.1ms'          },
  { label: 'Threat Analysis',    icon: Activity,    detail: 'Entropy 0.91 — exceeds anomaly threshold'           },
  { label: 'ML Classification',  icon: CheckCircle2,detail: 'Ensemble vote: CRITICAL — DoH Tunnel (94.7%)'       },
  { label: 'AI Intervention',    icon: ShieldAlert, detail: 'Autonomous action triggered by defense engine'       },
  { label: 'Tunnel Neutralized', icon: Lock,        detail: 'Session terminated — IP blocked — DB logged'        },
]

const MITIGATION_ACTIONS = [
  { icon: Lock,      label: 'Connection Blocked',    detail: 'Source IP added to deny-list at firewall',          color: 'text-red-400',     bg: 'bg-red-500/6 border-red-500/15'         },
  { icon: Shield,    label: 'Tunnel Isolated',        detail: 'Traffic stream quarantined from main network',      color: 'text-amber-400',   bg: 'bg-amber-500/6 border-amber-500/15'     },
  { icon: Bell,      label: 'Analyst Alerted',        detail: 'SOC incident ticket auto-created via webhook',      color: 'text-blue-400',    bg: 'bg-blue-500/6 border-blue-500/15'       },
  { icon: Database,  label: 'Database Logged',        detail: 'Full packet context stored in doh_sentinel.db',     color: 'text-emerald-400', bg: 'bg-emerald-500/6 border-emerald-500/15' },
  { icon: Activity,  label: 'Traffic Rate-Limited',   detail: 'Edge rule applied — 50 req/min cap on source IP',   color: 'text-amber-400',   bg: 'bg-amber-500/6 border-amber-500/15'     },
]

function PipelineStep({ step, index, activeStage }) {
  const done    = activeStage > index
  const active  = activeStage === index
  const StepIcon = step.icon

  return (
    <div className="flex gap-4">
      <div className="flex flex-col items-center">
        <div className={`w-9 h-9 rounded-xl border-2 flex items-center justify-center shrink-0 transition-all duration-500 ${
          done   ? 'border-emerald-500 bg-emerald-500/10' :
          active ? 'border-blue-500 bg-blue-500/10 shadow-[0_0_12px_rgba(59,130,246,0.2)]' :
                   'border-slate-700 bg-slate-800/50'
        }`}>
          {done   ? <CheckCircle2 size={15} className="text-emerald-400" />
           : active ? <Loader2   size={15} className="text-blue-400 animate-spin" />
                    : <StepIcon  size={15} className="text-slate-600" />
          }
        </div>
        {index < PIPELINE_STEPS.length - 1 && (
          <div className={`w-px flex-1 mt-2 transition-all duration-700 ${done ? 'bg-emerald-500/30' : 'bg-slate-800'}`} style={{ minHeight: 20 }} />
        )}
      </div>
      <div className="pb-5">
        <p className={`text-sm font-medium transition-colors ${active ? 'text-white' : done ? 'text-slate-300' : 'text-slate-600'}`}>
          {step.label}
        </p>
        <AnimatePresence>
          {(active || done) && (
            <motion.p
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              className="text-xs text-slate-500 mt-1 leading-relaxed"
            >
              {step.detail}
            </motion.p>
          )}
        </AnimatePresence>
      </div>
    </div>
  )
}

export default function AutonomousResponseCenter({ simStage, aiDefenseEnabled, setAiDefenseEnabled }) {
  const stage = simStage ?? -1
  const ToggleIcon = aiDefenseEnabled ? ToggleRight : ToggleLeft

  return (
    <section id="response" className="py-8 px-6 max-w-screen-2xl mx-auto">
      <div className="mb-6">
        <h2 className="text-lg font-semibold text-white">Autonomous Response Center</h2>
        <p className="text-slate-500 text-xs mt-1">AI-driven automated cyber defense pipeline and active mitigation actions</p>
      </div>

      {/* AI Defense Toggle — prominent */}
      <div className="mb-6 rounded-xl border border-slate-800 bg-slate-900 p-5">
        <div className="flex items-center justify-between flex-wrap gap-4">
          <div>
            <p className="text-sm font-semibold text-white">AI Autonomous Defense</p>
            <p className="text-slate-500 text-xs mt-0.5">
              {aiDefenseEnabled
                ? 'AI will automatically block, isolate, and respond to detected threats without manual approval.'
                : 'Manual mode — AI detects but all response actions require analyst approval before execution.'}
            </p>
          </div>
          <button
            onClick={() => setAiDefenseEnabled(v => !v)}
            className={`flex items-center gap-3 px-5 py-3 rounded-xl border font-semibold text-sm transition-all ${
              aiDefenseEnabled
                ? 'border-emerald-500/30 bg-emerald-500/8 text-emerald-300 hover:bg-emerald-500/15'
                : 'border-slate-700 bg-slate-800 text-slate-400 hover:bg-slate-700'
            }`}
          >
            <ToggleIcon size={22} className={aiDefenseEnabled ? 'text-emerald-400' : 'text-slate-500'} />
            {aiDefenseEnabled ? 'Autonomous ON' : 'Autonomous OFF'}
          </button>
        </div>

        {/* Status bar */}
        <div className="mt-4 flex flex-wrap gap-3">
          {[
            { label: 'Block malicious traffic',  enabled: aiDefenseEnabled },
            { label: 'Rate-limit suspicious IPs', enabled: aiDefenseEnabled },
            { label: 'Isolate infected sessions', enabled: aiDefenseEnabled },
            { label: 'Terminate tunnels',         enabled: aiDefenseEnabled },
            { label: 'Store alerts to DB',        enabled: true },
          ].map(item => (
            <div key={item.label} className={`flex items-center gap-1.5 text-xs px-3 py-1 rounded-full border ${
              item.enabled ? 'border-emerald-500/25 bg-emerald-500/6 text-emerald-400' : 'border-slate-700 bg-slate-800 text-slate-500'
            }`}>
              <span className={`w-1.5 h-1.5 rounded-full ${item.enabled ? 'bg-emerald-500' : 'bg-slate-600'}`} />
              {item.label}
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Pipeline */}
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-6">
          <h3 className="text-sm font-medium text-white mb-5">Response Pipeline</h3>
          <p className="text-xs text-slate-500 mb-6">
            Trigger via the <span className="text-blue-400 font-medium">Cyber Attack Lab</span> above to animate in real time
          </p>
          {PIPELINE_STEPS.map((step, i) => (
            <PipelineStep key={step.label} step={step} index={i} activeStage={stage} />
          ))}
        </div>

        {/* Mitigation actions */}
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
          <h3 className="text-sm font-medium text-white mb-1">Live Mitigation Actions</h3>
          <p className="text-xs text-slate-500 mb-5">Actions are activated when a threat reaches classification stage</p>
          <div className="space-y-3">
            {MITIGATION_ACTIONS.map((action, i) => (
              <motion.div
                key={action.label}
                animate={stage >= 4
                  ? { opacity: 1, x: 0 }
                  : { opacity: 0.4, x: -4 }
                }
                transition={{ delay: i * 0.12 }}
                className={`flex items-start gap-3 p-4 rounded-xl border ${action.bg}`}
              >
                <action.icon size={14} className={`${action.color} mt-0.5 shrink-0`} />
                <div>
                  <p className={`text-xs font-semibold ${action.color}`}>{action.label}</p>
                  <p className="text-[11px] text-slate-500 mt-0.5 leading-relaxed">{action.detail}</p>
                </div>
                {stage >= 4 && (
                  <CheckCircle2 size={13} className={`${action.color} ml-auto shrink-0 mt-0.5`} />
                )}
              </motion.div>
            ))}
          </div>
        </div>
      </div>
    </section>
  )
}
