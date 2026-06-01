import { motion } from "framer-motion";

export function AlertsPanel({ alerts }) {
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <div className="eyebrow">Alert Feed</div>
          <h2>Priority incidents</h2>
        </div>
      </div>
      <div className="alert-list">
        {alerts.length === 0 ? <div className="empty-state">No incidents yet. Start capture to populate the queue.</div> : null}
        {alerts.map((alert) => (
          <motion.article
            key={`${alert.id}-${alert.created_at}`}
            className={`alert-card severity-${alert.severity}`}
            initial={{ opacity: 0, x: 18 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ duration: 0.25 }}
          >
            <div className="alert-card-header">
              <span className={`severity-dot ${alert.severity}`} />
              <div>
                <h3>{alert.title}</h3>
                <small>{new Date(alert.created_at).toLocaleString()}</small>
              </div>
              <span className="confidence-pill">{Math.round((alert.confidence ?? 0) * 100)}%</span>
            </div>
            <p>{alert.description}</p>
            <div className="alert-meta">
              <span>{alert.attack_family}</span>
              <span>{alert.protocol}</span>
              <span>{alert.src_ip}</span>
            </div>
          </motion.article>
        ))}
      </div>
    </section>
  );
}

