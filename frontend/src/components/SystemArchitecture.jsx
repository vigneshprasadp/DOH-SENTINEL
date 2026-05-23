// src/components/SystemArchitecture.jsx
import { motion } from 'framer-motion'
import { Globe, Radar, Cpu, BrainCircuit, Database, ShieldAlert, LayoutDashboard, ChevronDown } from 'lucide-react'

const ICON_MAP = { Globe, Radar, Cpu, BrainCircuit, Database, ShieldAlert, LayoutDashboard }

const NODES = [
  { id: 'traffic',   label: 'User Traffic',          icon: 'Globe',           desc: 'Encrypted HTTPS/DoH packets from network interfaces',         color: 'text-slate-300',  border: 'border-slate-700',    bg: 'bg-slate-800'          },
  { id: 'sniffer',   label: 'Packet Sniffer',         icon: 'Radar',           desc: 'Libpcap-based sniffer captures raw network frames on eth0',    color: 'text-blue-300',   border: 'border-blue-500/30',  bg: 'bg-blue-500/8'         },
  { id: 'extractor', label: 'Feature Extractor',      icon: 'Cpu',             desc: 'Computes 22 statistical features per packet in <0.1ms',         color: 'text-blue-300',   border: 'border-blue-500/30',  bg: 'bg-blue-500/8'         },
  { id: 'ml',        label: 'ML Detection Engine',    icon: 'BrainCircuit',    desc: 'Ensemble: RF + XGBoost + LightGBM + Neural Network',           color: 'text-amber-300',  border: 'border-amber-500/30', bg: 'bg-amber-500/8'        },
  { id: 'intel',     label: 'Threat Intelligence',    icon: 'Database',        desc: 'Correlates against known IoCs and threat feeds',               color: 'text-blue-300',   border: 'border-blue-500/30',  bg: 'bg-blue-500/8'         },
  { id: 'response',  label: 'Response Engine',        icon: 'ShieldAlert',     desc: 'Automated actions: flag, alert, isolate, store, notify',        color: 'text-red-300',    border: 'border-red-500/30',   bg: 'bg-red-500/8'          },
  { id: 'dashboard', label: 'Dashboard Alert',        icon: 'LayoutDashboard', desc: 'Real-time WebSocket push to SOC analyst dashboard UI',          color: 'text-emerald-300',border: 'border-emerald-500/30',bg: 'bg-emerald-500/8'      },
]

export default function SystemArchitecture() {
  return (
    <section id="architecture" className="py-8 px-6 max-w-screen-2xl mx-auto pb-20">
      <div className="mb-8">
        <h2 className="text-lg font-semibold text-white">System Architecture</h2>
        <p className="text-slate-500 text-xs mt-1">End-to-end data flow from raw network traffic to SOC dashboard alert</p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-12 items-start">
        {/* Node flow */}
        <div className="flex flex-col items-center">
          {NODES.map((node, i) => {
            const Icon = ICON_MAP[node.icon]
            return (
              <div key={node.id} className="flex flex-col items-center w-full max-w-sm">
                <motion.div
                  initial={{ opacity: 0, scale: 0.95 }}
                  animate={{ opacity: 1, scale: 1 }}
                  transition={{ delay: i * 0.07 }}
                  className={`w-full rounded-xl border ${node.border} ${node.bg} p-4 flex items-center gap-4`}
                >
                  <div className={`w-9 h-9 rounded-lg ${node.bg} border ${node.border} flex items-center justify-center shrink-0`}>
                    <Icon size={16} className={node.color} />
                  </div>
                  <div>
                    <p className={`text-sm font-semibold ${node.color}`}>{node.label}</p>
                    <p className="text-[11px] text-slate-500 mt-0.5 leading-relaxed">{node.desc}</p>
                  </div>
                </motion.div>

                {i < NODES.length - 1 && (
                  <motion.div
                    initial={{ scaleY: 0 }}
                    animate={{ scaleY: 1 }}
                    transition={{ delay: i * 0.07 + 0.1 }}
                    className="flex flex-col items-center my-1"
                  >
                    <div className="w-px h-4 bg-slate-700" />
                    <ChevronDown size={14} className="text-slate-600" />
                    <div className="w-px h-4 bg-slate-700" />
                  </motion.div>
                )}
              </div>
            )
          })}
        </div>

        {/* Tech stack & notes */}
        <div className="space-y-5">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
            <h3 className="text-sm font-medium text-white mb-4">Technology Stack</h3>
            <div className="space-y-3">
              {[
                { layer: 'Runtime',     tech: 'Python 3.11 + FastAPI + Uvicorn (ASGI)',           color: 'text-blue-400'     },
                { layer: 'ML Engine',   tech: 'scikit-learn · XGBoost · LightGBM · TensorFlow',  color: 'text-amber-400'   },
                { layer: 'Explainability', tech: 'SHAP TreeExplainer (async background worker)', color: 'text-emerald-400' },
                { layer: 'Network',     tech: 'Scapy / libpcap packet capture & parsing',         color: 'text-blue-400'    },
                { layer: 'Database',    tech: 'SQLite + SQLAlchemy ORM',                          color: 'text-slate-300'   },
                { layer: 'Real-Time',   tech: 'WebSocket (FastAPI) with broadcast manager',       color: 'text-blue-400'    },
                { layer: 'Frontend',    tech: 'React 18 · Vite · TailwindCSS · Recharts',         color: 'text-emerald-400' },
              ].map(item => (
                <div key={item.layer} className="flex items-center gap-3 text-xs">
                  <span className="text-slate-600 w-28 shrink-0">{item.layer}</span>
                  <span className={`font-medium ${item.color}`}>{item.tech}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
            <h3 className="text-sm font-medium text-white mb-3">Dataset Overview</h3>
            <div className="space-y-2 text-xs">
              {[
                { label: 'Chrome Benign Traffic',  size: '265 MB', type: 'Benign',    color: 'text-emerald-400' },
                { label: 'Firefox Benign Traffic', size: '215 MB', type: 'Benign',    color: 'text-emerald-400' },
                { label: 'Malicious DoH Tunnels',  size: '22 MB',  type: 'Malicious', color: 'text-red-400'     },
              ].map(d => (
                <div key={d.label} className="flex items-center justify-between py-2 border-b border-slate-800 last:border-0">
                  <span className="text-slate-300">{d.label}</span>
                  <div className="flex items-center gap-3">
                    <span className="text-slate-500 font-mono">{d.size}</span>
                    <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                      d.type === 'Benign'
                        ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
                        : 'bg-red-500/10 border-red-500/20 text-red-400'
                    }`}>{d.type}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
            <h3 className="text-sm font-medium text-white mb-3">ML Model Performance</h3>
            <div className="space-y-2">
              {[
                { name: 'XGBoost',        f1: 97.8, auc: 98.1 },
                { name: 'LightGBM',       f1: 97.1, auc: 97.6 },
                { name: 'Random Forest',  f1: 96.2, auc: 97.0 },
                { name: 'Neural Network', f1: 95.4, auc: 96.5 },
              ].map(m => (
                <div key={m.name} className="flex items-center gap-4 text-xs">
                  <span className="text-slate-400 w-32 shrink-0">{m.name}</span>
                  <div className="flex-1">
                    <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                      <div className="h-full bg-blue-500 rounded-full" style={{ width: `${m.f1}%` }} />
                    </div>
                  </div>
                  <span className="text-slate-300 font-mono w-12 text-right">F1: {m.f1}%</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
