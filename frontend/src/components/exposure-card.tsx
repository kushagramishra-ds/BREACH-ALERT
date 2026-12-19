"use client";

import { useState } from "react";
import { ChevronDown } from "lucide-react";
import { Attribution, SimulatedBadge } from "@/components/attribution";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import type { Exposure } from "@/lib/api";

const fmt = (d: string | null) => (d ? new Date(d).toLocaleDateString(undefined, { dateStyle: "medium" }) : "unknown");

export function ExposureCard({ e, defaultOpen = false }: { e: Exposure; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <Card>
      <CardContent className="space-y-3 pt-6">
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="flex w-full items-start justify-between gap-3 text-left">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-semibold">{e.breach_name}</h3>
              {e.simulated && <SimulatedBadge />}
            </div>
            <p className="text-sm text-muted-foreground">
              {e.watch_email} · breach date {fmt(e.breach_date)} · first seen {fmt(e.first_seen_at)}
            </p>
          </div>
          <ChevronDown className={`mt-1 size-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`} aria-hidden />
        </button>
        <div className="flex flex-wrap gap-1.5">
          {e.data_classes.map((c) => (
            <Badge key={c} variant={/password|card|bank|social/i.test(c) ? "destructive" : "secondary"}>{c}</Badge>
          ))}
        </div>
        {open && (
          <div className="space-y-3 border-t border-border pt-3">
            <p className="text-xs text-muted-foreground">This breach report lists the data types above as exposed in that incident. It does not show that your data was misused.</p>
            <h4 className="text-sm font-medium">What you can do</h4>
            <ol className="list-decimal space-y-2 pl-5 text-sm">
              {e.recommendations.map((r) => {
                const [title, ...rest] = r.split(": ");
                return <li key={title}><span className="font-medium">{title}.</span> <span className="text-muted-foreground">{rest.join(": ")}</span></li>;
              })}
            </ol>
            {e.simulated ? <p className="text-xs text-amber-400">Simulated development data, not a real breach result.</p> : <Attribution />}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
