import { Download, PlayCircle, ShieldAlert, SquareTerminal } from "lucide-react";

const scenarios = [
  { value: "mixed", label: "Enterprise Mixed Traffic" },
  { value: "benign", label: "Baseline Only" },
  { value: "syn_flood", label: "SYN Flood Drill" },
  { value: "icmp_flood", label: "ICMP Flood Drill" },
  { value: "port_scan", label: "Port Scan Drill" },
  { value: "brute_force", label: "Brute Force Drill" },
  { value: "mitm", label: "MITM / ARP Spoof Drill" }
];

export function ControlPanel({
  captureState,
  role,
  controls,
  onScenarioChange,
  onModeChange,
  onStart,
  onStop,
  onExportLogs,
  onExportAlerts,
  onExportReport
}) {
  const isAdmin = role === "admin";

  return (
    <section className="panel control-panel">
      <div className="panel-heading">
        <div>
          <div className="eyebrow">Operator Controls</div>
          <h2>Capture orchestration</h2>
        </div>
        <div className={`status-badge ${captureState?.running ? "running" : "stopped"}`}>
          {captureState?.running ? "Monitoring live stream" : "Standby"}
        </div>
      </div>

      <div className="control-grid">
        <label>
          <span>Capture Mode</span>
          <select value={controls.mode} onChange={(event) => onModeChange(event.target.value)} disabled={!isAdmin}>
            <option value="simulation">Simulation</option>
            <option value="live">Live Packet Capture</option>
          </select>
        </label>
        <label>
          <span>Scenario</span>
          <select value={controls.scenario} onChange={(event) => onScenarioChange(event.target.value)} disabled={!isAdmin}>
            {scenarios.map((scenario) => (
              <option key={scenario.value} value={scenario.value}>
                {scenario.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      <div className="control-actions">
        <button className="primary-button" onClick={onStart} disabled={!isAdmin || captureState?.running}>
          <PlayCircle size={16} />
          Start capture
        </button>
        <button className="secondary-button" onClick={onStop} disabled={!isAdmin || !captureState?.running}>
          <ShieldAlert size={16} />
          Stop capture
        </button>
      </div>

      <div className="export-row">
        <button className="ghost-button" onClick={onExportLogs}>
          <Download size={15} />
          Packet CSV
        </button>
        <button className="ghost-button" onClick={onExportAlerts}>
          <Download size={15} />
          Alerts CSV
        </button>
        <button className="ghost-button" onClick={onExportReport}>
          <SquareTerminal size={15} />
          PDF report
        </button>
      </div>

      <p className="helper-copy">
        {isAdmin
          ? "Simulation mode injects realistic threat bursts without raw interface access. Live mode falls back to simulation if the host lacks packet capture privileges."
          : "Observer mode allows monitoring, filtering, export, and replay visibility without altering capture state."}
      </p>
    </section>
  );
}

