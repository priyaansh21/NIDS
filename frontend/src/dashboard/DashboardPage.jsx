import { startTransition, useEffect, useMemo, useState } from "react";
import { Download, LogOut, Radar, ShieldCheck, Siren, UserCircle2 } from "lucide-react";
import { motion } from "framer-motion";
import { AlertsPanel } from "../components/AlertsPanel";
import { AttackHistoryPanel } from "../components/AttackHistoryPanel";
import { ControlPanel } from "../components/ControlPanel";
import { MetricCard } from "../components/MetricCard";
import { NetworkMap } from "../components/NetworkMap";
import { PacketTable } from "../components/PacketTable";
import { SuspiciousIpsTable } from "../components/SuspiciousIpsTable";
import { IntrusionTimeline } from "../charts/IntrusionTimeline";
import { ProtocolChart } from "../charts/ProtocolChart";
import { ThreatHeatmap } from "../charts/ThreatHeatmap";
import { TrafficChart } from "../charts/TrafficChart";
import { useRealtimeStream } from "../hooks/useRealtimeStream";
import { apiClient } from "../services/api";

function mergeNewest(current, incoming, limit = 60) {
  const seen = new Set();
  const merged = [...incoming, ...current].filter((item) => {
    const key = `${item.id ?? "na"}-${item.created_at ?? item.timestamp}-${item.src_ip ?? item.attack_type}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
  return merged.slice(0, limit);
}

export function DashboardPage({ token, session, onLogout }) {
  const [metrics, setMetrics] = useState(null);
  const [logs, setLogs] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [history, setHistory] = useState([]);
  const [filters, setFilters] = useState({ protocol: "", severity: "", ip: "" });
  const [controls, setControls] = useState({ mode: "simulation", scenario: "mixed" });
  const [loading, setLoading] = useState(true);
  const [statusMessage, setStatusMessage] = useState("Secure session established.");

  useEffect(() => {
    let mounted = true;
    const loadDashboard = async () => {
      try {
        const [metricData, logData, alertData, historyData, captureState] = await Promise.all([
          apiClient.getMetrics(token),
          apiClient.getLogs(token, { limit: 160 }),
          apiClient.getAlerts(token, { limit: 40 }),
          apiClient.getAttackHistory(token),
          apiClient.getCaptureState(token)
        ]);
        if (!mounted) {
          return;
        }
        setMetrics({ ...metricData, capture: captureState });
        setLogs(logData);
        setAlerts(alertData);
        setHistory(historyData);
        setControls((current) => ({ ...current, mode: captureState.mode, scenario: captureState.scenario }));
      } catch (error) {
        setStatusMessage("Dashboard bootstrap failed. Verify the backend is running and your token is valid.");
      } finally {
        if (mounted) {
          setLoading(false);
        }
      }
    };
    loadDashboard();
    return () => {
      mounted = false;
    };
  }, [token]);

  useRealtimeStream({
    token,
    onMessage: (payload) => {
      startTransition(() => {
        if (payload.metrics) {
          setMetrics(payload.metrics);
        }
        if (payload.packet) {
          setLogs((current) => mergeNewest(current, [payload.packet], 180));
        }
        if (payload.alert) {
          setAlerts((current) => mergeNewest(current, [payload.alert], 60));
        }
      });
    }
  });

  const dashboardMetrics = useMemo(() => {
    if (!metrics) {
      return [];
    }
    return [
      {
        label: "Packets / Minute",
        value: metrics.packets_per_minute,
        accent: "#22d3ee",
        subtext: "Observed in rolling one-minute window"
      },
      {
        label: "Alerts / Hour",
        value: metrics.alerts_last_hour,
        accent: "#fb7185",
        subtext: "High-confidence detections in last hour"
      },
      {
        label: "Capture Mode",
        value: metrics.capture?.mode ?? "simulation",
        accent: "#fbbf24",
        subtext: metrics.capture?.running ? "Pipeline online" : "Capture idle"
      },
      {
        label: "WebSocket Clients",
        value: metrics.system_status?.websocket_clients ?? 0,
        accent: "#2dd4bf",
        subtext: "Active operator dashboards"
      }
    ];
  }, [metrics]);

  const handleFilterChange = (field, value) => {
    setFilters((current) => ({ ...current, [field]: value }));
  };

  const handleStart = async () => {
    try {
      const state = await apiClient.startCapture(token, controls);
      setMetrics((current) => ({ ...(current ?? {}), capture: state }));
      setStatusMessage(state.message ?? "Capture started.");
    } catch (error) {
      setStatusMessage("Unable to start capture. Admin privileges are required.");
    }
  };

  const handleStop = async () => {
    try {
      const state = await apiClient.stopCapture(token);
      setMetrics((current) => ({ ...(current ?? {}), capture: state }));
      setStatusMessage(state.message ?? "Capture stopped.");
    } catch (error) {
      setStatusMessage("Unable to stop capture.");
    }
  };

  const handleReplay = async (id) => {
    try {
      const response = await apiClient.replayAttack(token, id);
      setStatusMessage(`Replay queued for ${response.profile}.`);
    } catch (error) {
      setStatusMessage("Replay failed. Admin privileges are required.");
    }
  };

  if (loading) {
    return <div className="boot-screen">Booting telemetry fabric and loading enterprise threat context...</div>;
  }

  return (
    <div className="app-shell">
      <div className="noise-overlay" />
      <header className="topbar">
        <div>
          <div className="eyebrow">Security Operations Center</div>
          <h1>SentinelSphere Enterprise NIDS</h1>
        </div>
        <div className="topbar-actions">
          <div className="operator-badge">
            <UserCircle2 size={18} />
            <div>
              <strong>{session.username}</strong>
              <small>{session.role}</small>
            </div>
          </div>
          <button className="ghost-button" onClick={onLogout}>
            <LogOut size={15} />
            Sign out
          </button>
        </div>
      </header>

      <motion.div className="status-banner" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
        <Radar size={16} />
        <span>{statusMessage}</span>
      </motion.div>

      <section className="metric-grid">
        {dashboardMetrics.map((metric) => (
          <MetricCard key={metric.label} {...metric} />
        ))}
      </section>

      <section className="hero-grid">
        <TrafficChart data={metrics?.traffic_series ?? []} />
        <ControlPanel
          captureState={metrics?.capture}
          role={session.role}
          controls={controls}
          onScenarioChange={(scenario) => setControls((current) => ({ ...current, scenario }))}
          onModeChange={(mode) => setControls((current) => ({ ...current, mode }))}
          onStart={handleStart}
          onStop={handleStop}
          onExportLogs={() => apiClient.exportLogs(token)}
          onExportAlerts={() => apiClient.exportAlerts(token)}
          onExportReport={() => apiClient.exportReport(token)}
        />
      </section>

      <section className="main-grid">
        <div className="left-column">
          <div className="grid-two">
            <ProtocolChart breakdown={metrics?.protocol_breakdown ?? {}} />
            <ThreatHeatmap cells={metrics?.heatmap ?? []} />
          </div>
          <PacketTable packets={logs} filters={filters} onFilterChange={handleFilterChange} />
          <div className="grid-two">
            <AttackHistoryPanel items={history} role={session.role} onReplay={handleReplay} />
            <IntrusionTimeline items={metrics?.timeline ?? alerts.slice(0, 12)} />
          </div>
        </div>

        <div className="right-column">
          <NetworkMap nodes={metrics?.network_nodes ?? []} />
          <SuspiciousIpsTable items={metrics?.top_suspicious_ips ?? []} />
          <AlertsPanel alerts={alerts.slice(0, 10)} />
        </div>
      </section>

      <footer className="footer-strip">
        <div><ShieldCheck size={15} /> Database {metrics?.system_status?.database ?? "online"}</div>
        <div><Siren size={15} /> ML engine {metrics?.system_status?.ml_model ?? "ready"}</div>
        <div><Download size={15} /> Exports enabled</div>
      </footer>
    </div>
  );
}
