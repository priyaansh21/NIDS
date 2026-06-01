import { useEffect, useState } from "react";
import { DashboardPage } from "./dashboard/DashboardPage";
import { LoginScreen } from "./components/LoginScreen";
import { apiClient } from "./services/api";

const TOKEN_KEY = "sentinelsphere-token";
const SESSION_KEY = "sentinelsphere-session";

function loadSession() {
  try {
    const token = window.localStorage.getItem(TOKEN_KEY);
    const session = window.localStorage.getItem(SESSION_KEY);
    return {
      token: token ?? "",
      session: session ? JSON.parse(session) : null
    };
  } catch {
    return { token: "", session: null };
  }
}

export default function App() {
  const initial = loadSession();
  const [token, setToken] = useState(initial.token);
  const [session, setSession] = useState(initial.session);
  const [bootstrapping, setBootstrapping] = useState(Boolean(initial.token && initial.session));

  useEffect(() => {
    if (!token || !session) {
      setBootstrapping(false);
      return;
    }
    apiClient
      .me(token)
      .then((profile) => {
        setSession(profile);
      })
      .catch(() => {
        window.localStorage.removeItem(TOKEN_KEY);
        window.localStorage.removeItem(SESSION_KEY);
        setToken("");
        setSession(null);
      })
      .finally(() => setBootstrapping(false));
  }, [token, session?.username]);

  const handleLogin = (payload) => {
    setToken(payload.access_token);
    setSession({ username: payload.username, role: payload.role });
    window.localStorage.setItem(TOKEN_KEY, payload.access_token);
    window.localStorage.setItem(
      SESSION_KEY,
      JSON.stringify({ username: payload.username, role: payload.role })
    );
  };

  const handleLogout = () => {
    window.localStorage.removeItem(TOKEN_KEY);
    window.localStorage.removeItem(SESSION_KEY);
    setToken("");
    setSession(null);
  };

  if (!token || !session) {
    return <LoginScreen onLogin={handleLogin} />;
  }

  if (bootstrapping) {
    return <div className="boot-screen">Re-establishing secure operator session...</div>;
  }

  return <DashboardPage token={token} session={session} onLogout={handleLogout} />;
}

