"use client";

import { useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Attribution } from "@/components/attribution";
import { hardNavigate, api, errorText, type Account, type Consent } from "@/lib/api";
import { useApi } from "@/lib/hooks";

export default function SettingsPage() {
  const { data: consent, reload } = useApi<Consent>("/account/consent");
  const { data: account, reload: reloadAccount } = useApi<Account>("/account");
  const [ack, setAck] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");

  async function act(fn: () => Promise<unknown>, ok: string) {
    setMsg(null);
    try { await fn(); setMsg({ ok: true, text: ok }); setAck(false); await Promise.all([reload(), reloadAccount()]); }
    catch (e) { setMsg({ ok: false, text: errorText(e) }); }
  }

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
      {msg && <Alert variant={msg.ok ? "default" : "destructive"} role={msg.ok ? "status" : "alert"}><AlertDescription>{msg.text}</AlertDescription></Alert>}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Have I Been Pwned lookups</CardTitle>
          <CardDescription>Optional. Required only for live breach lookups.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {consent?.provider_mode === "mock" && <Alert><AlertDescription>This server currently uses <strong>simulated</strong> breach data. No email addresses are sent to Have I Been Pwned, whatever you choose here.</AlertDescription></Alert>}
          <div className="rounded-md border border-border bg-muted/40 p-4 text-sm" id="hibp-disclosure">{consent?.disclosure}</div>
          {consent?.hibp_email_sharing ? (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-sm">Opted in{consent.consented_at ? ` on ${new Date(consent.consented_at).toLocaleDateString()}` : ""}.</p>
              <Button variant="outline" onClick={() => act(() => api("/account/consent", { method: "PUT", body: { hibp_email_sharing: false } }), "You have opted out. No more addresses will be sent.")}>Opt out</Button>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex items-start gap-2">
                <Checkbox id="ack" checked={ack} onCheckedChange={(v) => setAck(v === true)} aria-describedby="hibp-disclosure" />
                <Label htmlFor="ack" className="text-sm font-normal leading-snug">I understand that my full email addresses will be sent to Have I Been Pwned, and that this is not anonymous.</Label>
              </div>
              <Button disabled={!ack} onClick={() => act(() => api("/account/consent", { method: "PUT", body: { hibp_email_sharing: true, acknowledged_disclosure: true } }), "You have opted in.")}>Opt in</Button>
            </div>
          )}
          <Attribution />
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle className="text-base">Plan</CardTitle><CardDescription>{account ? `You are on the ${account.plan} plan: up to ${account.plan_entitlements.max_watches} watched address(es)${account.plan_entitlements.auto_scan ? ", daily automatic scans" : ", manual scans only"}.` : "Loading…"}</CardDescription></CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          {(["free", "family"] as const).map((p) => (
            <Button key={p} variant={account?.plan === p ? "default" : "outline"} className="capitalize" disabled={account?.plan === p}
              onClick={() => act(() => api("/plan/switch", { method: "POST", body: { plan: p } }), `Switched to ${p} (development only).`)}>{p}</Button>
          ))}
          <p className="w-full text-xs text-muted-foreground">Plan switching is for local development. Billing is not connected yet.</p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle className="text-base">Security</CardTitle><CardDescription>Change your password or end every session on every device.</CardDescription></CardHeader>
        <CardContent className="space-y-4">
          <form className="grid gap-3 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); if (newPw.length < 12) return setMsg({ ok: false, text: "Use a new password of at least 12 characters." });
            act(() => api("/auth/password", { method: "POST", body: { current_password: curPw, new_password: newPw } }), "Password changed. Other devices were signed out.").then(() => { setCurPw(""); setNewPw(""); }); }}>
            <div className="space-y-2"><Label htmlFor="cur">Current password</Label><Input id="cur" type="password" autoComplete="current-password" required value={curPw} onChange={(e) => setCurPw(e.target.value)} /></div>
            <div className="space-y-2"><Label htmlFor="new">New password</Label><Input id="new" type="password" autoComplete="new-password" required value={newPw} onChange={(e) => setNewPw(e.target.value)} /></div>
            <div className="sm:col-span-2"><Button type="submit" variant="outline">Change password</Button></div>
          </form>
          <Button variant="outline" onClick={async () => { try { await api("/auth/logout-all", { method: "POST" }); hardNavigate("/login"); } catch (e) { setMsg({ ok: false, text: errorText(e) }); } }}>Sign out of all devices</Button>
        </CardContent>
      </Card>

      <Card className="border-destructive/50">
        <CardHeader><CardTitle className="text-base text-destructive">Delete account</CardTitle><CardDescription>Permanently deletes your account, watched addresses, exposures and alerts.</CardDescription></CardHeader>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-2"><Label htmlFor="del">Type DELETE to confirm</Label><Input id="del" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} autoComplete="off" /></div>
          <Button variant="destructive" disabled={confirmText !== "DELETE"} onClick={async () => { try { await api("/account", { method: "DELETE" }); hardNavigate("/login"); } catch (e) { setMsg({ ok: false, text: errorText(e) }); } }}>Delete my account</Button>
        </CardContent>
      </Card>
    </>
  );
}
