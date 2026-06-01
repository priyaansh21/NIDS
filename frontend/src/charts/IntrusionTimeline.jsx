export function IntrusionTimeline({ items }) {
  return (
    <section className="panel">
      <div className="panel-heading compact">
        <div>
          <div className="eyebrow">Intrusion Timeline</div>
          <h2>Latest escalations</h2>
        </div>
      </div>
      <div className="timeline-list">
        {items.length === 0 ? <div className="empty-state">Timeline entries will appear as alerts are raised.</div> : null}
        {items.map((item) => (
          <div className="timeline-item" key={`${item.id}-${item.created_at}`}>
            <span className={`timeline-pulse ${item.severity}`} />
            <div>
              <strong>{item.attack_type.replaceAll("_", " ")}</strong>
              <small>
                {new Date(item.created_at).toLocaleTimeString()} | {item.src_ip} {"->"} {item.dst_ip}
              </small>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
