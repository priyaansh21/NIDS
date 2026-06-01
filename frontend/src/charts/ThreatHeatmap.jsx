import { Fragment } from "react";

export function ThreatHeatmap({ cells }) {
  const severities = ["low", "medium", "high", "critical"];
  const families = ["DoS/DDoS", "Probe", "R2L", "U2R"];

  const valueFor = (family, severity) =>
    cells.find((cell) => cell.family === family && cell.severity === severity)?.value ?? 0;

  return (
    <section className="panel">
      <div className="panel-heading compact">
        <div>
          <div className="eyebrow">Attack Frequency</div>
          <h2>Threat heatmap</h2>
        </div>
      </div>
      <div className="heatmap-grid">
        <div />
        {severities.map((severity) => (
          <span key={severity} className="heatmap-label">
            {severity}
          </span>
        ))}
        {families.map((family) => (
          <Fragment key={family}>
            <span key={`${family}-label`} className="heatmap-label left">
              {family}
            </span>
            {severities.map((severity) => {
              const value = valueFor(family, severity);
              const intensity = Math.min(1, value / 8);
              return (
                <div
                  key={`${family}-${severity}`}
                  className="heatmap-cell"
                  style={{
                    background: `linear-gradient(145deg, rgba(34, 211, 238, ${0.1 + intensity * 0.45}), rgba(251, 113, 133, ${0.08 + intensity * 0.7}))`
                  }}
                >
                  {value}
                </div>
              );
            })}
          </Fragment>
        ))}
      </div>
    </section>
  );
}
