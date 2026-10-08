import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, getSnapshot, openStream, sendDecision, startAudit } from "../api/client";
import type { AgentEvent, AuditSnapshot } from "../types";

const RUN_PARAM = "run";

function setRunInUrl(runId: string | null) {
  const url = new URL(window.location.href);
  if (runId) url.searchParams.set(RUN_PARAM, runId);
  else url.searchParams.delete(RUN_PARAM);
  window.history.replaceState(null, "", url);
}

/**
 * Owns the run lifecycle: start -> stream events -> refresh snapshot -> approve/reject.
 * The run id lives in the URL (?run=...), so a reload or the GitHub sign-in round trip
 * lands back on the same run.
 */
export function useAudit() {
  const [runId, setRunId] = useState<string | null>(null);
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [snapshot, setSnapshot] = useState<AuditSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [streaming, setStreaming] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const close = useRef<() => void>(() => {});

  const reset = useCallback(() => {
    close.current();
    setRunId(null); setEvents([]); setSnapshot(null); setStreaming(false); setDeciding(false);
    setRunInUrl(null);
  }, []);

  const refresh = useCallback(async (id: string) => {
    try {
      setSnapshot(await getSnapshot(id));
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) {
        reset();
        setError("That audit no longer exists (the backend was restarted). Start a new one.");
      } else {
        setError(e instanceof Error ? e.message : String(e));
      }
    }
  }, [reset]);

  const subscribe = useCallback((id: string) => {
    close.current();
    setEvents([]);            // the stream replays everything from the start
    setStreaming(true);
    close.current = openStream(
      id,
      (e) => {
        setEvents((prev) => [...prev, e]);
        // results appear as each agent finishes, not only at the end
        if (e.agent !== "reachability" && e.status !== "running") void refresh(id);
      },
      () => { setStreaming(false); void refresh(id); },
    );
  }, [refresh]);

  const start = useCallback(async (repoUrl: string) => {
    setError(null);
    close.current();
    setSnapshot(null); setEvents([]);
    try {
      const id = await startAudit(repoUrl);
      setRunId(id);
      setRunInUrl(id);
      subscribe(id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [subscribe]);

  const decide = useCallback(async (approved: boolean) => {
    if (!runId) return;
    setError(null);
    setDeciding(true);
    try {
      await sendDecision(runId, approved);
      setSnapshot((s) => (s ? { ...s, status: "running" } : s));
      subscribe(runId);       // the backend closed the stream at the gate; reopen it
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setDeciding(false);
    }
  }, [runId, subscribe]);

  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get(RUN_PARAM);
    if (id) { setRunId(id); subscribe(id); }
    return () => close.current();
  }, [subscribe]);

  return { runId, events, snapshot, error, streaming, deciding, start, decide, reset, setError };
}
