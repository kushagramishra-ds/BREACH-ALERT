"use client";

import Link from "next/link";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Bell, Clock, Mail, ShieldAlert } from "lucide-react";
import { SimulatedBadge } from "@/components/attribution";
import { ExposureCard } from "@/components/exposure-card";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { Exposure, Summary } from "@/lib/api";
import { useApi } from "@/lib/hooks";

function Stat({ label, value, hint, icon: Icon, tone = "" }: { label: string; value: string | number; hint?: string; icon: typeof Mail; tone?: string }) {
  return (
    <Card>
      <CardContent className="flex items-center gap-4 pt-6">
        <div className={`rounded-md bg-muted p-2 ${tone}`}><Icon className="size-5" aria-hidden /></div>
        <div><p className="text-2xl font-semibold leading-none">{value}</p><p className="mt-1 text-xs text-muted-foreground">{label}{hint ? ` · ${hint}` : ""}</p></div>
      </CardContent>
    </Card>
  );
}

function Chart({ data, x, y, layout = "horizontal" }: { data: object[]; x: string; y: string; layout?: "horizontal" | "vertical" }) {
  if (!data.length) return <p className="py-10 text-center text-sm text-muted-foreground">Nothing to show yet.</p>;
  const v = layout === "vertical";
  return (
    <div className="h-56 w-full" role="img" aria-label="Chart">
      <ResponsiveContainer>
        <BarChart data={data} layout={layout} margin={{ left: v ? 40 : 0, right: 8 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
          {v ? <><XAxis type="number" allowDecimals={false} stroke="var(--muted-foreground)" fontSize={12} /><YAxis type="category" dataKey={x} width={110} stroke="var(--muted-foreground)" fontSize={12} /></>
             : <><XAxis dataKey={x} stroke="var(--muted-foreground)" fontSize={12} /><YAxis allowDecimals={false} stroke="var(--muted-foreground)" fontSize={12} /></>}
          <Tooltip contentStyle={{ background: "var(--card)", border: "1px solid var(--border)", borderRadius: 8 }} cursor={{ fill: "var(--muted)" }} />
          <Bar dataKey={y} fill="var(--primary)" radius={4} maxBarSize={40} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export default function Dashboard() {
  const { data: s, loading } = useApi<Summary>("/dashboard/summary");
  const { data: ex } = useApi<{ items: Exposure[] }>("/exposures");

  if (loading || !s) return <p className="text-sm text-muted-foreground">Loading dashboard…</p>;
  const recent = (ex?.items ?? []).slice(0, 3);
  const unverified = s.watches - s.verified_watches;

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
        {s.simulated && <SimulatedBadge />}
      </div>
      {s.simulated && (
        <Alert><AlertDescription>You are viewing <strong>simulated</strong> data from the development provider. These are not real breach results.</AlertDescription></Alert>
      )}
      {unverified > 0 && (
        <Alert><AlertDescription>{unverified} watched address{unverified > 1 ? "es are" : " is"} not verified yet and will not be scanned. <Link className="underline" href="/watches">Verify now</Link></AlertDescription></Alert>
      )}
      {s.failed_notifications > 0 && (
        <Alert variant="destructive"><AlertDescription>{s.failed_notifications} alert{s.failed_notifications > 1 ? "s" : ""} could not be delivered.</AlertDescription></Alert>
      )}
      <section aria-label="Summary" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Watched emails" value={`${s.verified_watches}/${s.watches}`} hint="verified" icon={Mail} />
        <Stat label="Exposures" value={s.exposures} icon={ShieldAlert} tone={s.exposures ? "text-destructive" : "text-primary"} />
        <Stat label="Alerts pending" value={s.pending_notifications} icon={Bell} />
        <Stat label="Last scan" value={s.last_scan_at ? new Date(s.last_scan_at).toLocaleDateString() : "Never"} icon={Clock} />
      </section>
      <section className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle className="text-base">Exposures over time</CardTitle><CardDescription>New exposures by month first seen</CardDescription></CardHeader>
          <CardContent><Chart data={s.exposures_by_month} x="month" y="count" /></CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle className="text-base">Exposed data types</CardTitle><CardDescription>Most common across your exposures</CardDescription></CardHeader>
          <CardContent><Chart data={s.data_classes} x="data_class" y="count" layout="vertical" /></CardContent>
        </Card>
      </section>
      <section className="space-y-3">
        <div className="flex items-center justify-between"><h2 className="text-lg font-semibold">Recent exposures</h2><Link className="text-sm underline" href="/exposures">View all</Link></div>
        {recent.length ? recent.map((e, i) => <ExposureCard key={e.id} e={e} defaultOpen={i === 0} />)
          : <Card><CardContent className="py-8 text-center text-sm text-muted-foreground">No exposures found. Add and verify an email on the <Link className="underline" href="/watches">watch list</Link>, then run a scan.</CardContent></Card>}
      </section>
    </>
  );
}
