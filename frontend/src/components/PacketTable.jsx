import { useDeferredValue, useMemo } from "react";

export function PacketTable({ packets, filters, onFilterChange }) {
  const deferredPackets = useDeferredValue(packets);

  const filtered = useMemo(() => {
    return deferredPackets.filter((packet) => {
      const protocolMatch = !filters.protocol || packet.protocol === filters.protocol;
      const severityMatch = !filters.severity || packet.severity === filters.severity;
      const searchTerm = filters.ip.trim();
      const ipMatch =
        !searchTerm ||
        packet.src_ip.includes(searchTerm) ||
        packet.dst_ip.includes(searchTerm);
      return protocolMatch && severityMatch && ipMatch;
    });
  }, [deferredPackets, filters]);

  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <div className="eyebrow">Telemetry</div>
          <h2>Packet stream and forensic search</h2>
        </div>
        <div className="filter-strip">
          <select value={filters.protocol} onChange={(event) => onFilterChange("protocol", event.target.value)}>
            <option value="">All protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="ARP">ARP</option>
          </select>
          <select value={filters.severity} onChange={(event) => onFilterChange("severity", event.target.value)}>
            <option value="">All severities</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <input
            value={filters.ip}
            onChange={(event) => onFilterChange("ip", event.target.value)}
            placeholder="Filter by source or destination IP"
          />
        </div>
      </div>

      <div className="packet-table">
        <div className="packet-table-header">
          <span>Time</span>
          <span>Flow</span>
          <span>Protocol</span>
          <span>Classification</span>
          <span>Severity</span>
          <span>Confidence</span>
        </div>
        {filtered.length === 0 ? <div className="empty-state">No packets match the current filters.</div> : null}
        {filtered.slice(0, 24).map((packet) => (
          <div className="packet-row" key={`${packet.id ?? packet.timestamp}-${packet.src_ip}-${packet.dst_ip}`}>
            <span>{new Date(packet.timestamp).toLocaleTimeString()}</span>
            <div className="flow-cell">
              <strong>{packet.src_ip}</strong>
              <small>{packet.dst_ip}</small>
            </div>
            <span>{packet.protocol}</span>
            <div>
              <strong>{packet.attack_type.replaceAll("_", " ")}</strong>
              <small>{packet.attack_family}</small>
            </div>
            <span className={`severity-pill ${packet.severity}`}>{packet.severity}</span>
            <span>{Math.round((packet.confidence ?? 0) * 100)}%</span>
          </div>
        ))}
      </div>
    </section>
  );
}

