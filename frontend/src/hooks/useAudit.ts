import { useCallback, useEffect, useRef, useState } from "react";
import { getSnapshot, openStream, sendDecision, startAudit } from "../api/client";
import type { AgentEvent, AuditSnapshot } from "../types";

/** Owns the run lifecycle: start -> stream events -> refresh snapshot -> approve/reject. */
export function useAudit() {
  const [runId, setRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [snapshot, setSnapshot] = useState<AuditSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const close = useRef<() => void>(() => {});

  const subscribe = useCallback((id: string) => {
    close.current();
    setEvents([]);
    close.current = openStream(
      id,
      (e) => setEvents((prev) => [...prev, e]),
      // the stream ends at the human gate and at completion: refresh the snapshot either way
      () => getSnapshot(id).then(setSnapshot).catch((e) => setError(String(e))),
    );
  }, []);

  const start = useCallback(async (repoUrl: string) => {
    setError(null);
    setSnapshot(null);
    try {
      const id = await startAudit(repoUrl);
      setRunId(id);
      subscribe(id);
    } catch (e) {
      setError(String(e));
    }
  }, [subscribe]);

  const decide = useCallback(async (approved: boolean) => {
    if (!runId) return;
    try {
      await sendDecision(runId, approved);
      subscribe(runId); // backend closed the old stream at the gate; reopen (it replays past events)
    } catch (e) {
      setError(String(e));
    }
  }, [runId, subscribe]);

  useEffect(() => () => close.current(), []);
  return { runId, events, snapshot, error, start, decide };
}
