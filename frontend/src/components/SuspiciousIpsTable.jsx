export function SuspiciousIpsTable({ items }) {
  return (
    <section className="panel">
      <div className="panel-heading compact">
        <div>
          <div className="eyebrow">Watchlist</div>
          <h2>Top suspicious IPs</h2>
        </div>
      </div>
      <div className="table-lite">
        <div className="table-lite-header">
          <span>Source</span>
          <span>Events</span>
        </div>
        {items.length === 0 ? (
          <div className="empty-state">Suspicious IPs will appear here as the detector escalates traffic.</div>
        ) : (
          items.map((item) => (
            <div className="table-lite-row" key={item.ip}>
              <strong>{item.ip}</strong>
              <span>{item.count}</span>
            </div>
          ))
        )}
      </div>
    </section>
  );
}

