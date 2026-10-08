import type { ReactNode } from "react";
import { ArrowRight, Check, ChevronRight, CircleAlert, CircleCheck, GitPullRequest, Info, LoaderCircle, TriangleAlert, X } from "lucide-react";
import { signIn } from "../api/client";
import type { AuditSnapshot, AuthState } from "../types";
import DiffViewer from "./DiffViewer";
import { GitHubMark } from "./Header";
import PrBody from "./PrBody";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Separator } from "@/components/ui/separator";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { LEVEL_CLASS, STATUS_CLASS } from "@/lib/reach";
import { cn } from "@/lib/utils";

interface Props {
  snapshot: AuditSnapshot;
  auth: AuthState | null;
  deciding: boolean;
  onDecision: (approved: boolean) => void;
}

function Label({ children }: { children: ReactNode }) {
  return <h4 className="mb-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">{children}</h4>;
}

function Section({ title, defaultOpen, children }: { title: string; defaultOpen?: boolean; children: ReactNode }) {
  return (
    <Collapsible defaultOpen={defaultOpen}>
      <CollapsibleTrigger className="group flex w-full items-center gap-1.5 text-sm font-medium">
        <ChevronRight className="size-4 text-muted-foreground transition-transform group-data-[panel-open]:rotate-90" />
        {title}
      </CollapsibleTrigger>
      <CollapsibleContent><div className="pt-3">{children}</div></CollapsibleContent>
    </Collapsible>
  );
}

function Note({ text }: { text: string }) {
  const kind = text.startsWith("FAIL:") ? "fail" : text.startsWith("warning:") ? "warn" : text.startsWith("note:") ? "info" : "ok";
  const Icon = { fail: CircleAlert, warn: TriangleAlert, info: Info, ok: CircleCheck }[kind];
  const tone = { fail: "text-red-400", warn: "text-amber-400", info: "text-sky-400", ok: "text-emerald-400" }[kind];
  return (
    <li className="flex gap-2 rounded-md border px-3 py-2 text-sm">
      <Icon className={cn("mt-0.5 size-4 shrink-0", tone)} />
      <span className="min-w-0 break-words">{text.replace(/^(FAIL|warning|note):\s*/, "")}</span>
    </li>
  );
}

/** FR-30 / FR-24: nothing is written to GitHub until the human approves what is shown here. */
export default function ApprovalPanel({ snapshot, auth, deciding, onDecision }: Props) {
  const { remediation, verification, status, pr_url, scored } = snapshot;
  if (!remediation) return null;

  const hasChanges = remediation.changes.length > 0;
  const awaiting = status === "awaiting_approval";
  const canOpenPr = !!auth && (auth.authenticated || auth.server_token);
  const byId = new Map(scored.map((s) => [s.finding.id, s]));

  return (
    <Card className={cn(awaiting && "ring-2 ring-amber-500/50")}>
      <CardHeader>
        <CardTitle>{hasChanges ? "Proposed fix" : "No automatic fix"}</CardTitle>
        <CardDescription className={cn(hasChanges && "font-mono text-foreground")}>
          {hasChanges ? remediation.pr_title : "Nothing could be patched safely and automatically. See what needs manual review below."}
        </CardDescription>
        {verification && hasChanges && (
          <CardAction>
            <Badge variant="outline" className={cn("gap-1", STATUS_CLASS[verification.ok ? "completed" : "failed"])}>
              {verification.ok ? <Check /> : <X />}
              {verification.ok ? "Verified" : "Verification failed"} · attempt {verification.attempt}
            </Badge>
          </CardAction>
        )}
      </CardHeader>

      <CardContent className="flex flex-col gap-5">
        {hasChanges && (
          <>
            <Table>
              <TableHeader>
                <TableRow><TableHead>Package</TableHead><TableHead>Version</TableHead><TableHead>Closes</TableHead></TableRow>
              </TableHeader>
              <TableBody>
                {remediation.changes.map((c) => (
                  <TableRow key={c.package}>
                    <TableCell className="font-medium">{c.package}</TableCell>
                    <TableCell className="font-mono text-xs">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="text-muted-foreground">{c.old}</span>
                        <ArrowRight className="size-3 text-muted-foreground" />
                        <span className="font-semibold">{c.new}</span>
                      </span>
                    </TableCell>
                    <TableCell className="whitespace-normal font-mono text-xs">{c.cves_closed.join(", ") || "–"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div>
              <Label>Changes to requirements.txt</Label>
              <DiffViewer diff={remediation.diff} />
            </div>
          </>
        )}

        {verification && verification.notes.length > 0 && (
          <div>
            <Label>Verifier checks</Label>
            <ul className="flex flex-col gap-1.5">{verification.notes.map((n, i) => <Note key={i} text={n} />)}</ul>
          </div>
        )}

        {remediation.manual_review.length > 0 && (
          <div>
            <Label>Needs manual review</Label>
            <ul className="flex flex-col gap-1.5">
              {remediation.manual_review.map((c) => (
                <li key={c.package} className="flex flex-wrap items-center gap-x-2 rounded-md border px-3 py-2 text-sm">
                  <span className="font-medium">{c.package}</span>
                  <span className="font-mono text-xs">{c.old} → {c.new}</span>
                  <span className="text-xs text-muted-foreground">
                    not applied automatically{c.cves_closed.length ? ` · would close ${c.cves_closed.join(", ")}` : ""}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {remediation.not_patched.length > 0 && (
          <>
            <Separator />
            <Section title={`Not patched (${remediation.not_patched.length})`}>
              <ul className="flex flex-col gap-1.5 text-sm">
                {remediation.not_patched.map((id) => {
                  const s = byId.get(id);
                  return (
                    <li key={id} className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs">{s?.finding.cve ?? id}</span>
                      {s && <span className="font-medium">{s.finding.package}</span>}
                      {s && <Badge variant="outline" className={cn("h-4 rounded-md px-1.5 text-[10px]", LEVEL_CLASS[s.reach.level])}>{s.reach.level}</Badge>}
                      <span className="text-xs text-muted-foreground">
                        {s?.reach.level === "L0" ? "not reachable, reported only" : !s?.finding.fixed_in.length ? "no fixed release" : "not closed by the chosen version"}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </Section>
          </>
        )}

        {hasChanges && (
          <>
            <Separator />
            <Section title="Pull request preview" defaultOpen={awaiting}>
              <PrBody markdown={remediation.pr_body} />
            </Section>
          </>
        )}

        {status === "rejected" && (
          <Alert>
            <X />
            <AlertTitle>Rejected</AlertTitle>
            <AlertDescription>No changes were made to the repository.</AlertDescription>
          </Alert>
        )}
        {pr_url && (
          <Alert className="border-emerald-500/30">
            <GitPullRequest className="text-emerald-400" />
            <AlertTitle>Pull request opened</AlertTitle>
            <AlertDescription>
              <a href={pr_url} target="_blank" rel="noreferrer" className="break-all underline underline-offset-4">{pr_url}</a>
            </AlertDescription>
          </Alert>
        )}
      </CardContent>

      {awaiting && (
        <CardFooter className="flex-col items-start gap-3">
          {canOpenPr ? (
            <>
              <p className="text-xs text-muted-foreground">
                {auth?.authenticated
                  ? <>The pull request will be opened as <span className="font-medium text-foreground">@{auth.user?.login}</span>.</>
                  : "The pull request will be opened with the server's GitHub token."}
                {" "}Nothing is written to GitHub until you approve.
              </p>
              <div className="flex flex-wrap gap-2">
                <Button size="lg" disabled={deciding} onClick={() => onDecision(true)}>
                  {deciding ? <LoaderCircle className="animate-spin" /> : <GitPullRequest />}
                  {deciding ? "Working" : "Approve and open PR"}
                </Button>
                <Button size="lg" variant="destructive" disabled={deciding} onClick={() => onDecision(false)}><X /> Reject</Button>
              </div>
            </>
          ) : (
            <>
              <p className="text-xs text-muted-foreground">
                {auth?.oauth_configured
                  ? "Sign in with GitHub to open this pull request as yourself. You will come straight back to this audit."
                  : "Opening a pull request needs GitHub credentials: configure the GitHub OAuth app or GITHUB_TOKEN on the backend."}
              </p>
              <div className="flex flex-wrap gap-2">
                {auth?.oauth_configured && (
                  <Button size="lg" onClick={signIn}><GitHubMark /> Sign in with GitHub to approve</Button>
                )}
                <Button size="lg" variant="destructive" disabled={deciding} onClick={() => onDecision(false)}><X /> Reject</Button>
              </div>
            </>
          )}
        </CardFooter>
      )}
    </Card>
  );
}
