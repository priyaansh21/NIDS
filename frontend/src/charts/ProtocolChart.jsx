import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";

const COLORS = ["#22d3ee", "#fbbf24", "#fb7185", "#8b5cf6", "#14b8a6"];

export function ProtocolChart({ breakdown }) {
  const data = Object.entries(breakdown ?? {}).map(([name, value]) => ({ name, value }));

  return (
    <section className="panel chart-panel">
      <div className="panel-heading compact">
        <div>
          <div className="eyebrow">Protocol Mix</div>
          <h2>Network composition</h2>
        </div>
      </div>
      <div className="chart-shell">
        <ResponsiveContainer width="100%" height={260}>
          <PieChart>
            <Pie
              data={data}
              dataKey="value"
              nameKey="name"
              innerRadius={58}
              outerRadius={88}
              paddingAngle={4}
            >
              {data.map((entry, index) => (
                <Cell key={entry.name} fill={COLORS[index % COLORS.length]} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                background: "rgba(7, 18, 31, 0.95)",
                border: "1px solid rgba(34, 211, 238, 0.3)",
                borderRadius: 16
              }}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

