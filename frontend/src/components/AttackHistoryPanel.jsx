import { Play } from "lucide-react";

export function AttackHistoryPanel({ items, role, onReplay }) {
  const isAdmin = role === "admin";

  return (
    <section className="panel">
      <div className="panel-heading compact">
        <div>
          <div className="eyebrow">Replay Console</div>
          <h2>Past attacks</h2>
        </div>
      </div>
      <div className="history-list">
        {items.length === 0 ? <div className="empty-state">Historical attacks will accumulate after detections fire.</div> : null}
        {items.map((item) => (
          <article className="history-card" key={item.id}>
            <div>
              <strong>{item.attack_type.replaceAll("_", " ")}</strong>
              <small>
                {item.src_ip} {"->"} {item.dst_ip}
              </small>
            </div>
            <div className="history-actions">
              <span className={`severity-pill ${item.severity}`}>{item.severity}</span>
              <button className="ghost-button small" onClick={() => onReplay(item.id)} disabled={!isAdmin}>
                <Play size={14} />
                Replay
              </button>
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}
