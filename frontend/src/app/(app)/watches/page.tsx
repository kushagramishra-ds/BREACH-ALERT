"use client";

import Link from "next/link";
import { useState } from "react";
import { CheckCircle2, Loader2, RefreshCw, Trash2 } from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, ApiError, errorText, type Account, type Watch } from "@/lib/api";
import { useApi } from "@/lib/hooks";

type Msg = { kind: "ok" | "err"; text: string; link?: { href: string; label: string } };

export default function WatchesPage() {
  const { data, reload, loading } = useApi<{ items: Watch[] }>("/watches");
  const { data: account, reload: reloadAccount } = useApi<Account>("/account");
  const [email, setEmail] = useState("");
  const [msg, setMsg] = useState<Msg | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function run(key: string, fn: () => Promise<Msg | void>) {
    setBusy(key); setMsg(null);
    try { const m = await fn(); if (m) setMsg(m); await Promise.all([reload(), reloadAccount()]); }
    catch (e) {
      const consent = e instanceof ApiError && e.kind === "consent-required";
      setMsg({ kind: "err", text: errorText(e), link: consent ? { href: "/settings", label: "Open settings" } : undefined });
    } finally { setBusy(null); }
  }

  const add = (e: React.FormEvent) => { e.preventDefault(); run("add", async () => { await api("/watches", { method: "POST", body: { email } }); setEmail(""); return { kind: "ok", text: "Added. Verify the address to start monitoring." }; }); };
  const verify = (w: Watch) => run(`v${w.id}`, async () => {
    const r = await api<{ dev_verification_token: string | null }>(`/watches/${w.id}/resend-verification`, { method: "POST" });
    return r.dev_verification_token
      ? { kind: "ok", text: "Development mode: no real email is sent. Use the link to confirm.", link: { href: `/verify?watch=${w.id}&token=${r.dev_verification_token}`, label: "Confirm this address" } }
      : { kind: "ok", text: "Verification email sent. Open the link in it to confirm." };
  });
  const scan = (w: Watch) => run(`s${w.id}`, async () => { await api(`/watches/${w.id}/scan`, { method: "POST" }); return { kind: "ok", text: "Scan queued. Results appear shortly." }; });
  const del = (w: Watch) => { if (confirm(`Stop watching ${w.email}? Its exposures and alerts are deleted.`)) run(`d${w.id}`, async () => { await api(`/watches/${w.id}`, { method: "DELETE" }); }); };

  const items = data?.items ?? [];
  const limit = account?.plan_entitlements.max_watches;
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Watched emails</h1>
      {msg && <Alert variant={msg.kind === "err" ? "destructive" : "default"} role={msg.kind === "err" ? "alert" : "status"}>
        <AlertDescription>{msg.text} {msg.link && <Link className="underline" href={msg.link.href}>{msg.link.label}</Link>}</AlertDescription></Alert>}
      <Card>
        <CardHeader><CardTitle className="text-base">Add an address {limit !== undefined && <span className="font-normal text-muted-foreground">({account?.watch_count}/{limit} used)</span>}</CardTitle></CardHeader>
        <CardContent>
          <form onSubmit={add} className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1 space-y-2"><Label htmlFor="new-email">Email address</Label>
              <Input id="new-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="name@example.com" /></div>
            <Button type="submit" disabled={busy === "add"}>{busy === "add" ? "Adding…" : "Add"}</Button>
          </form>
          <p className="mt-3 text-xs text-muted-foreground">You must prove you own an address before it is scanned.</p>
        </CardContent>
      </Card>
      {loading ? <p className="text-sm text-muted-foreground">Loading…</p> : !items.length ? (
        <Card><CardContent className="py-10 text-center text-sm text-muted-foreground">No watched addresses yet.</CardContent></Card>
      ) : (
        <ul className="space-y-3">
          {items.map((w) => (
            <li key={w.id}><Card><CardContent className="flex flex-col gap-3 pt-6 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 space-y-1">
                <p className="truncate font-medium">{w.email}</p>
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  {w.verified ? <Badge variant="secondary"><CheckCircle2 className="size-3 text-primary" aria-hidden /> Verified</Badge> : <Badge variant="outline" className="border-amber-500/60 text-amber-400">Not verified</Badge>}
                  <Badge variant="outline" className="capitalize">{w.scan_status === "never" ? "not scanned" : w.scan_status}</Badge>
                  {w.last_scan_at && <span>Last scan {new Date(w.last_scan_at).toLocaleString()}</span>}
                </div>
              </div>
              <div className="flex shrink-0 flex-wrap gap-2">
                {!w.verified && <Button size="sm" onClick={() => verify(w)} disabled={busy === `v${w.id}`}>Verify</Button>}
                <Button size="sm" variant="outline" onClick={() => scan(w)} disabled={!w.verified || busy === `s${w.id}`} title={w.verified ? "Scan now" : "Verify first"}>
                  {busy === `s${w.id}` ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" aria-hidden />} Scan
                </Button>
                <Button size="sm" variant="ghost" onClick={() => del(w)} aria-label={`Delete ${w.email}`}><Trash2 className="size-4" /></Button>
              </div>
            </CardContent></Card></li>
          ))}
        </ul>
      )}
    </>
  );
}
