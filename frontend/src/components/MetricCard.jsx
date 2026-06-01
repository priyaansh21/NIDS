import { motion } from "framer-motion";

export function MetricCard({ label, value, accent, subtext }) {
  return (
    <motion.div
      className="metric-card"
      style={{ "--accent": accent }}
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35 }}
    >
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{subtext}</small>
    </motion.div>
  );
}

