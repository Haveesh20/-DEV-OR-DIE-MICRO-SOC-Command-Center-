import { useEffect, useRef, useState } from "react";

import { getStoredTokens } from "./api";

const WS_BASE_URL = import.meta.env.VITE_WS_URL || "ws://localhost:8000/ws/soc/";

export type WSEventName =
  | "connection.ready"
  | "log.new"
  | "incident.created"
  | "incident.updated"
  | "metrics.tick"
  | "anomaly.spike";

export interface WSEnvelope<T = unknown> {
  event: WSEventName | string;
  data: T;
}

export type ConnectionState = "connecting" | "connected" | "disconnected";

export function useSOCWebSocket(onEvent: (msg: WSEnvelope) => void): ConnectionState {
  const [status, setStatus] = useState<ConnectionState>("disconnected");
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let unmounted = false;

    const connect = () => {
      const { access } = getStoredTokens();
      if (!access || unmounted) {
        setStatus("disconnected");
        return;
      }

      setStatus("connecting");
      const sep = WS_BASE_URL.includes("?") ? "&" : "?";
      ws = new WebSocket(`${WS_BASE_URL}${sep}token=${encodeURIComponent(access)}`);

      ws.onopen = () => {
        if (!unmounted) setStatus("connected");
      };

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data) as WSEnvelope;
          handlerRef.current(parsed);
        } catch {
          // ignore malformed frames
        }
      };

      ws.onclose = () => {
        if (unmounted) return;
        setStatus("disconnected");
        reconnectTimer = window.setTimeout(connect, 3000);
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();

    return () => {
      unmounted = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      ws?.close();
    };
  }, []);

  return status;
}
