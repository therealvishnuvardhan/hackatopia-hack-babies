import type { AgentEvent, AuditSnapshot } from "../types";
import { mockEvents, mockSnapshot } from "../mocks/mockAudit";

export const API = import.meta.env.VITE_API_URL ?? "http://localhost:8000";
export const USE_MOCKS = import.meta.env.VITE_USE_MOCKS === "true";

export async function startAudit(repoUrl: string): Promise<string> {
  if (USE_MOCKS) return mockSnapshot.run_id;
  const r = await fetch(`${API}/audit`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ repo_url: repoUrl }),
  });
  if (!r.ok) throw new Error(`startAudit failed: ${r.status}`);
  return (await r.json()).run_id;
}

export async function getSnapshot(runId: string): Promise<AuditSnapshot> {
  if (USE_MOCKS) return mockSnapshot;
  const r = await fetch(`${API}/audit/${runId}`);
  if (!r.ok) throw new Error(`getSnapshot failed: ${r.status}`);
  return r.json();
}

export async function sendDecision(runId: string, approved: boolean): Promise<void> {
  if (USE_MOCKS) return;
  const r = await fetch(`${API}/audit/${runId}/decision`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ approved }),
  });
  if (!r.ok) throw new Error(`decision failed: ${r.status}`);
}

/** Opens the SSE stream. Returns a close function. In mock mode replays mockEvents. */
export function openStream(
  runId: string, onEvent: (e: AgentEvent) => void, onDone: (status: string) => void,
): () => void {
  if (USE_MOCKS) {
    const timers = mockEvents.map((e, i) => setTimeout(() => onEvent(e), i * 600));
    timers.push(setTimeout(() => onDone("awaiting_approval"), mockEvents.length * 600));
    return () => timers.forEach(clearTimeout);
  }
  const es = new EventSource(`${API}/audit/${runId}/stream`);
  es.addEventListener("agent", (m) => onEvent(JSON.parse((m as MessageEvent).data)));
  es.addEventListener("done", (m) => { onDone(JSON.parse((m as MessageEvent).data).status); es.close(); });
  es.onerror = () => es.close();
  return () => es.close();
}
