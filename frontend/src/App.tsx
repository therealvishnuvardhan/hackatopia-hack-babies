import { CircleAlert } from "lucide-react";
import { useAudit } from "./hooks/useAudit";
import { useAuth } from "./hooks/useAuth";
import Header from "./components/Header";
import UrlForm from "./components/UrlForm";
import RunBanner from "./components/RunBanner";
import AgentTimeline from "./components/AgentTimeline";
import SummaryTiles from "./components/SummaryTiles";
import RiskTable from "./components/RiskTable";
import ComponentsPanel from "./components/ComponentsPanel";
import ApprovalPanel from "./components/ApprovalPanel";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";

export default function App() {
  const audit = useAudit();
  const { auth, repos, authError, clearAuthError, signOut } = useAuth();
  const { runId, events, snapshot, streaming } = audit;
  const status = snapshot?.status ?? (runId ? "running" : null);
  const busy = !!runId && (streaming || audit.deciding) && status === "running";
  const hasResults = !!snapshot?.components.length;

  return (
    <div className="min-h-screen bg-background">
      <Header auth={auth} onSignOut={signOut} />
      <main className="mx-auto flex max-w-7xl flex-col gap-4 px-4 py-6 sm:px-6">
        {authError && <Notice title="Sign-in failed" text={authError} onClose={clearAuthError} />}
        {audit.error && <Notice title="Something went wrong" text={audit.error} onClose={() => audit.setError(null)} />}

        <UrlForm onSubmit={audit.start} busy={busy} repos={repos} initial={snapshot?.repo_url} />

        {!runId && <Intro />}

        {runId && (
          <>
            <RunBanner runId={runId} status={status!} snapshot={snapshot} onNew={audit.reset} />
            <div className="grid items-start gap-4 lg:grid-cols-[340px_minmax(0,1fr)]">
              <AgentTimeline events={events} scored={snapshot?.scored ?? []} />
              <div className="flex min-w-0 flex-col gap-4">
                {hasResults && <SummaryTiles snapshot={snapshot!} />}
                {snapshot && snapshot.scored.length > 0 && (
                  <RiskTable scored={snapshot.scored} repoUrl={snapshot.repo_url} />
                )}
                {snapshot?.remediation && (
                  <ApprovalPanel snapshot={snapshot} auth={auth}
                                 deciding={audit.deciding || (streaming && status === "running")}
                                 onDecision={audit.decide} />
                )}
                {hasResults && <ComponentsPanel components={snapshot!.components} scored={snapshot!.scored} />}
                {!hasResults && status === "running" && (
                  <Card>
                    <CardHeader>
                      <CardTitle>Working on it</CardTitle>
                      <CardDescription>Results appear here as each agent finishes.</CardDescription>
                    </CardHeader>
                    <CardContent className="flex flex-col gap-3">
                      <Skeleton className="h-16 w-full" />
                      <Skeleton className="h-40 w-full" />
                    </CardContent>
                  </Card>
                )}
              </div>
            </div>
          </>
        )}
      </main>
    </div>
  );
}

function Notice({ title, text, onClose }: { title: string; text: string; onClose: () => void }) {
  return (
    <Alert variant="destructive">
      <CircleAlert />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{text}</AlertDescription>
      <AlertAction>
        <Button variant="ghost" size="sm" onClick={onClose}>Dismiss</Button>
      </AlertAction>
    </Alert>
  );
}

function Intro() {
  const steps = [
    ["Build the SBOM", "Clone the repo and list every direct and transitive package."],
    ["Map live vulnerability data", "CVSS, EPSS exploit probability and CISA KEV status for each one."],
    ["Prove reachability", "Find the file and line that actually calls the vulnerable code."],
    ["Rank by real risk", "A reachable medium outranks an unreachable critical."],
    ["Open a verified fix", "A checked pull request, opened only after you approve it."],
  ];
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-xl">Which of your dependency alerts actually matter?</CardTitle>
        <CardDescription>
          Paste a public Python repository with a <code className="font-mono text-foreground">requirements.txt</code>. Eight agents will:
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ol className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {steps.map(([title, text], i) => (
            <li key={title} className="rounded-lg border p-3">
              <div className="mb-2 flex size-6 items-center justify-center rounded-full bg-muted text-xs font-semibold">{i + 1}</div>
              <div className="text-sm font-medium">{title}</div>
              <div className="mt-1 text-xs text-muted-foreground">{text}</div>
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}
