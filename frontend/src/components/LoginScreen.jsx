import { motion } from "framer-motion";
import { LockKeyhole, Shield, UserRound } from "lucide-react";
import { useState } from "react";
import { apiClient } from "../services/api";

export function LoginScreen({ onLogin }) {
  const [form, setForm] = useState({ username: "priyaansh", password: "priyaansh21" });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      const payload = await apiClient.login(form);
      onLogin(payload);
    } catch (submitError) {
      setError("Authentication failed. Check the seeded operator credentials or your JWT settings.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="noise-overlay" />
      <motion.div
        className="login-panel"
        initial={{ opacity: 0, scale: 0.96, y: 24 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        transition={{ duration: 0.5 }}
      >
        <div className="eyebrow">Enterprise SOC Console</div>
        <h1>SentinelSphere NIDS</h1>
        <p className="login-copy">
          Hybrid signature and anomaly detection for enterprise network telemetry, replayable attack drills,
          and real-time situational awareness.
        </p>

        <div className="credential-strip">
          <div>
            <span>Admin</span>
            <strong>priyaansh / priyaansh21</strong>
          </div>
          <div>
            <span>Analyst</span>
            <strong>analyst / Analyst@123</strong>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="login-form">
          <label>
            <span><UserRound size={16} /> Username</span>
            <input
              value={form.username}
              onChange={(event) => setForm((current) => ({ ...current, username: event.target.value }))}
              placeholder="Enter your operator ID"
            />
          </label>
          <label>
            <span><LockKeyhole size={16} /> Password</span>
            <input
              type="password"
              value={form.password}
              onChange={(event) => setForm((current) => ({ ...current, password: event.target.value }))}
              placeholder="Enter your password"
            />
          </label>

          {error ? <div className="form-error">{error}</div> : null}

          <button className="primary-button" disabled={loading} type="submit">
            <Shield size={16} />
            {loading ? "Authenticating..." : "Enter Command Center"}
          </button>
        </form>
      </motion.div>
    </div>
  );
}

