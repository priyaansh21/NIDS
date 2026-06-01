const WIDTH = 760;
const HEIGHT = 310;
const HOME = { lat: 28.6139, lon: 77.209, label: "Protected DC" };

function project(lat, lon) {
  const x = ((lon + 180) / 360) * WIDTH;
  const y = ((90 - lat) / 180) * HEIGHT;
  return { x, y };
}

function buildArc(from, to) {
  const controlX = (from.x + to.x) / 2;
  const controlY = Math.min(from.y, to.y) - 70;
  return `M ${from.x} ${from.y} Q ${controlX} ${controlY} ${to.x} ${to.y}`;
}

export function NetworkMap({ nodes }) {
  const home = project(HOME.lat, HOME.lon);

  return (
    <section className="panel">
      <div className="panel-heading compact">
        <div>
          <div className="eyebrow">Threat Geography</div>
          <h2>Global ingress map</h2>
        </div>
      </div>

      <div className="map-wrapper">
        <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="network-map" role="img" aria-label="Threat source map">
          <defs>
            <linearGradient id="mapGlow" x1="0%" x2="100%" y1="0%" y2="100%">
              <stop offset="0%" stopColor="rgba(42, 222, 232, 0.1)" />
              <stop offset="100%" stopColor="rgba(244, 63, 94, 0.35)" />
            </linearGradient>
          </defs>
          <rect x="0" y="0" width={WIDTH} height={HEIGHT} rx="28" fill="rgba(7, 18, 31, 0.8)" />
          {Array.from({ length: 9 }).map((_, index) => (
            <line
              key={`h-${index}`}
              x1="0"
              y1={index * 38}
              x2={WIDTH}
              y2={index * 38}
              stroke="rgba(84, 112, 137, 0.18)"
            />
          ))}
          {Array.from({ length: 13 }).map((_, index) => (
            <line
              key={`v-${index}`}
              x1={index * 58}
              y1="0"
              x2={index * 58}
              y2={HEIGHT}
              stroke="rgba(84, 112, 137, 0.14)"
            />
          ))}

          <circle cx={home.x} cy={home.y} r="8" fill="#22d3ee" />
          <circle cx={home.x} cy={home.y} r="20" fill="rgba(34, 211, 238, 0.18)" />
          <text x={home.x + 12} y={home.y + 4} fill="#e2f7ff" fontSize="14">
            {HOME.label}
          </text>

          {nodes.map((node) => {
            const point = project(node.lat ?? 0, node.lon ?? 0);
            return (
              <g key={node.ip}>
                <path d={buildArc(point, home)} fill="none" stroke="url(#mapGlow)" strokeWidth="2.4" />
                <circle cx={point.x} cy={point.y} r={Math.min(18, 4 + node.count)} fill="rgba(244, 63, 94, 0.36)" />
                <circle cx={point.x} cy={point.y} r="4.5" fill="#fb7185" />
                <text x={point.x + 8} y={point.y - 8} fill="#f8fafc" fontSize="11">
                  {node.country}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </section>
  );
}

