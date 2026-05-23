// src/App.jsx — Root component composing the full advanced platform
import Navbar              from './components/Navbar'
import HeroDashboard       from './components/HeroDashboard'
import CyberAttackLab      from './components/CyberAttackLab'
import LiveTrafficMonitor  from './components/LiveTrafficMonitor'
import AIDetectionEngine   from './components/AIDetectionEngine'
import ThreatResponseCenter from './components/ThreatResponseCenter'
import ExplainabilityPanel from './components/ExplainabilityPanel'
import AlertCenter         from './components/AlertCenter'
import SystemArchitecture  from './components/SystemArchitecture'
import PacketInspector     from './components/PacketInspector'
import SectionDivider      from './components/SectionDivider'
import { useDashboard }    from './hooks/useDashboard'

export default function App() {
  const d = useDashboard()

  return (
    <div className="min-h-screen bg-slate-950 text-slate-300">
      <Navbar wsConnected={d.wsConnected} metrics={d.metrics} />

      <main>
        {/* 1. System Overview */}
        <HeroDashboard metrics={d.metrics} />

        {/* 2. Live Cyber Attack Lab — MAIN FEATURE */}
        <SectionDivider />
        <CyberAttackLab
          attackActive={d.attackActive}
          attackType={d.attackType}
          attackLogs={d.attackLogs}
          attackIntensity={d.attackIntensity}
          defenseStage={d.defenseStage}
          interventionLog={d.interventionLog}
          startAttack={d.startAttack}
          stopAttack={d.stopAttack}
        />

        {/* 3. AI Detection & Intervention */}
        <SectionDivider />
        <AIDetectionEngine
          currentThreatScore={d.currentThreatScore}
          activeModel={d.activeModel}
          interventionLog={d.interventionLog}
        />

        {/* 4. Packet Deep Inspection (live table) */}
        <SectionDivider />
        <LiveTrafficMonitor
          packets={d.packets}
          trafficHistory={d.trafficHistory}
          onPacketClick={d.setSelectedPacket}
        />

        {/* 5. Autonomous Response Center */}
        <SectionDivider />
        <ThreatResponseCenter
          simStage={d.simStage}
          aiDefenseEnabled={d.aiDefenseEnabled}
          setAiDefenseEnabled={d.setAiDefenseEnabled}
        />

        {/* 6. Explainable AI */}
        <SectionDivider />
        <ExplainabilityPanel />

        {/* 7. Live Threat Logs */}
        <SectionDivider />
        <AlertCenter
          alerts={d.alerts}
          filteredAlerts={d.filteredAlerts}
          alertFilter={d.alertFilter}
          setAlertFilter={d.setAlertFilter}
        />

        {/* 8. System Architecture */}
        <SectionDivider />
        <SystemArchitecture />
      </main>

      {/* Packet Deep Inspection Drawer (portal-level) */}
      <PacketInspector
        packet={d.selectedPacket}
        onClose={() => d.setSelectedPacket(null)}
      />
    </div>
  )
}
