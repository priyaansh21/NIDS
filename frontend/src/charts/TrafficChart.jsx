import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";

export function TrafficChart({ data }) {
  return (
    <section className="panel chart-panel">
      <div className="panel-heading compact">
        <div>
          <div className="eyebrow">Realtime Throughput</div>
          <h2>Traffic pulse</h2>
        </div>
      </div>
      <div className="chart-shell">
        <ResponsiveContainer width="100%" height={260}>
          <AreaChart data={data}>
            <defs>
              <linearGradient id="packetGradient" x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.9} />
                <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="maliciousGradient" x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor="#fb7185" stopOpacity={0.8} />
                <stop offset="100%" stopColor="#fb7185" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="rgba(148, 163, 184, 0.12)" vertical={false} />
            <XAxis dataKey="label" stroke="#7dd3fc" fontSize={11} />
            <YAxis stroke="#7dd3fc" fontSize={11} />
            <Tooltip
              contentStyle={{
                background: "rgba(7, 18, 31, 0.95)",
                border: "1px solid rgba(34, 211, 238, 0.3)",
                borderRadius: 16
              }}
            />
            <Area type="monotone" dataKey="packets" stroke="#22d3ee" fill="url(#packetGradient)" strokeWidth={2.4} />
            <Area type="monotone" dataKey="malicious" stroke="#fb7185" fill="url(#maliciousGradient)" strokeWidth={2.2} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

