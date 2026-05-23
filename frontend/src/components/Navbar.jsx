// src/components/Navbar.jsx
import { Shield, Wifi, WifiOff, Activity } from 'lucide-react'

const NAV_LINKS = [
  { href: '#overview',       label: 'Overview'    },
  { href: '#attack-lab',     label: 'Attack Lab'  },
  { href: '#detection',      label: 'Detection'   },
  { href: '#traffic',        label: 'Traffic'     },
  { href: '#response',       label: 'Response'    },
  { href: '#alerts',         label: 'Threat Logs' },
]

export default function Navbar({ wsConnected, metrics }) {
  const uptime = metrics?.uptime ?? 0
  const h = String(Math.floor(uptime / 3600)).padStart(2, '0')
  const m = String(Math.floor((uptime % 3600) / 60)).padStart(2, '0')
  const s = String(Math.floor(uptime % 60)).padStart(2, '0')

  return (
    <header className="sticky top-0 z-50 border-b border-slate-800 bg-slate-950/95 backdrop-blur-sm">
      <div className="max-w-screen-2xl mx-auto px-6 h-14 flex items-center justify-between">

        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center">
            <Shield size={16} className="text-blue-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-white font-semibold tracking-tight text-sm">DoH Sentinel</span>
            <span className="text-slate-600 text-xs font-mono">v2.0.4</span>
          </div>
        </div>

        {/* Nav */}
        <nav className="hidden lg:flex items-center gap-0.5">
          {NAV_LINKS.map(({ href, label }) => (
            <a
              key={label}
              href={href}
              className="px-3 py-1.5 rounded-md text-xs font-medium text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
            >
              {label}
            </a>
          ))}
        </nav>

        {/* Status */}
        <div className="flex items-center gap-4 text-xs">
          <div className="hidden sm:flex items-center gap-1.5 text-slate-600 font-mono">
            <Activity size={11} />
            <span>{h}:{m}:{s}</span>
          </div>

          <div className="flex items-center gap-1.5">
            {wsConnected
              ? <><Wifi size={12} className="text-emerald-400" /><span className="text-emerald-400 font-medium">Live</span></>
              : <><WifiOff size={12} className="text-amber-400" /><span className="text-amber-400 font-medium">Simulated</span></>
            }
          </div>

          <div className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
            <span className="text-emerald-400 font-medium">Defense Active</span>
          </div>
        </div>
      </div>
    </header>
  )
}
