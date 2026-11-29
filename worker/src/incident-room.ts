import { DurableObject } from "cloudflare:workers";

/**
 * Live room for one scan or incident. The extension and the dashboard connect over WebSocket
 * (hibernation API, so idle rooms cost nothing); agents and the API post events to /broadcast.
 */
export class IncidentRoom extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/broadcast" && request.method === "POST") {
      const event = await request.text();
      for (const ws of this.ctx.getWebSockets()) {
        try {
          ws.send(event);
        } catch {
          /* client went away; hibernation API cleans up */
        }
      }
      return new Response(null, { status: 204 });
    }

    if (request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      this.ctx.acceptWebSocket(pair[1]);
      pair[1].send(JSON.stringify({ type: "hello", room: url.searchParams.get("room") }));
      return new Response(null, { status: 101, webSocket: pair[0] });
    }

    return new Response("not found", { status: 404 });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    // Clients only listen; answer pings so they can detect dead connections.
    if (message === "ping") ws.send("pong");
  }

  async webSocketClose(ws: WebSocket, code: number): Promise<void> {
    ws.close(code, "closing");
  }
}

export async function broadcast(env: Env, room: string, event: Record<string, unknown>): Promise<void> {
  const stub = env.INCIDENT_ROOM.get(env.INCIDENT_ROOM.idFromName(room));
  await stub.fetch("https://room/broadcast", { method: "POST", body: JSON.stringify(event) });
}
