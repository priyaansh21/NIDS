const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000";

async function request(path, options = {}, token) {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(options.headers ?? {})
    }
  });

  if (!response.ok) {
    const message = await response.text();
    throw new Error(message || `Request failed with status ${response.status}`);
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    return response.json();
  }
  return response.blob();
}

async function download(path, token, filename) {
  const blob = await request(path, { method: "GET", headers: {} }, token);
  const url = window.URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  window.URL.revokeObjectURL(url);
}

export const apiClient = {
  login(payload) {
    return request("/auth/login", { method: "POST", body: JSON.stringify(payload) });
  },
  me(token) {
    return request("/auth/me", { method: "GET" }, token);
  },
  getMetrics(token) {
    return request("/metrics", { method: "GET" }, token);
  },
  getLogs(token, params = {}) {
    const search = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "" && value !== false) {
        search.append(key, value);
      }
    });
    return request(`/get-logs?${search.toString()}`, { method: "GET" }, token);
  },
  getAlerts(token, params = {}) {
    const search = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        search.append(key, value);
      }
    });
    return request(`/alerts?${search.toString()}`, { method: "GET" }, token);
  },
  getAttackHistory(token) {
    return request("/attack-history?limit=100", { method: "GET" }, token);
  },
  getCaptureState(token) {
    return request("/capture-state", { method: "GET" }, token);
  },
  startCapture(token, payload) {
    return request("/start-capture", { method: "POST", body: JSON.stringify(payload) }, token);
  },
  stopCapture(token) {
    return request("/stop-capture", { method: "POST" }, token);
  },
  replayAttack(token, id) {
    return request(`/simulations/replay/${id}`, { method: "POST" }, token);
  },
  exportLogs(token) {
    return download("/export/logs.csv", token, "nids_packet_logs.csv");
  },
  exportAlerts(token) {
    return download("/export/alerts.csv", token, "nids_alerts.csv");
  },
  exportReport(token) {
    return download("/export/report.pdf", token, "nids_report.pdf");
  }
};

export const apiBase = API_BASE;

