import { useEffect, useState } from "react";
import { LogOut, ShieldCheck } from "lucide-react";
import { getHealth, signIn, USE_MOCKS } from "../api/client";
import type { AuthState, Health } from "../types";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

interface Props { auth: AuthState | null; onSignOut: () => void; }

export default function Header({ auth, onSignOut }: Props) {
  const [health, setHealth] = useState<Health | null | "down">(null);

  useEffect(() => {
    getHealth().then(setHealth).catch(() => setHealth("down"));
  }, []);

  const down = health === "down";
  const mode = USE_MOCKS ? "Mock data"
    : down ? "Backend offline"
      : health?.stubs.length ? "Stub agents"
        : health?.offline ? "Offline cache"
          : health ? "Live" : "";

  return (
    <header className="sticky top-0 z-20 border-b bg-background">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="flex size-9 items-center justify-center rounded-lg bg-primary text-primary-foreground">
            <ShieldCheck className="size-5" />
          </div>
          <div>
            <div className="text-sm font-semibold leading-tight">Threat Pilot</div>
            <div className="text-xs text-muted-foreground">Reachability-aware dependency risk</div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {mode && (
            <Badge variant="outline" className="gap-1.5">
              <span className={cn("size-1.5 rounded-full", down ? "bg-red-500" : mode === "Live" ? "bg-emerald-500" : "bg-amber-500")} />
              {mode}
            </Badge>
          )}
          {auth?.authenticated && auth.user ? (
            <div className="flex items-center gap-2">
              <Avatar className="size-7">
                {auth.user.avatar_url && <AvatarImage src={auth.user.avatar_url} alt="" />}
                <AvatarFallback>{auth.user.login[0].toUpperCase()}</AvatarFallback>
              </Avatar>
              <a href={auth.user.html_url ?? "#"} target="_blank" rel="noreferrer" className="text-sm font-medium hover:underline">
                @{auth.user.login}
              </a>
              <Button variant="ghost" size="sm" onClick={onSignOut}><LogOut /> Sign out</Button>
            </div>
          ) : auth?.oauth_configured ? (
            <Button onClick={signIn}><GitHubMark /> Sign in with GitHub</Button>
          ) : auth ? (
            <Tooltip>
              <TooltipTrigger render={<span className="text-xs text-muted-foreground" />}>
                GitHub sign-in not configured
              </TooltipTrigger>
              <TooltipContent>Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in backend/.env</TooltipContent>
            </Tooltip>
          ) : null}
        </div>
      </div>
    </header>
  );
}

export function GitHubMark() {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
    </svg>
  );
}
