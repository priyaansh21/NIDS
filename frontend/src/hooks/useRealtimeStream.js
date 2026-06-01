import { useEffect } from "react";
import { apiBase } from "../services/api";

function toWebSocketUrl(base, token) {
  const url = new URL("/ws/stream", base);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  if (token) {
    url.searchParams.set("token", token);
  }
  return url.toString();
}

export function useRealtimeStream({ token, onMessage }) {
  useEffect(() => {
    if (!token || !onMessage) {
      return undefined;
    }

    const socket = new WebSocket(toWebSocketUrl(apiBase, token));
    socket.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        onMessage(payload);
      } catch (error) {
        console.error("Unable to parse websocket payload", error);
      }
    };

    const heartbeat = window.setInterval(() => {
      if (socket.readyState === WebSocket.OPEN) {
        socket.send("ping");
      }
    }, 15000);

    return () => {
      window.clearInterval(heartbeat);
      socket.close();
    };
  }, [token, onMessage]);
}

