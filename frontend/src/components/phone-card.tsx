"use client";

import { useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, errorText, type Account } from "@/lib/api";

export function PhoneCard({ account, onChange }: { account: Account | null; onChange: () => Promise<void> }) {
  const [phone, setPhone] = useState("");
  const [code, setCode] = useState("");
  const [pending, setPending] = useState<{ masked: string; devCode: string | null } | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const family = account?.plan_entitlements.sms_enabled;

  async function run(fn: () => Promise<void>) {
    setMsg(null);
    try { await fn(); } catch (e) { setMsg({ ok: false, text: errorText(e) }); }
  }
  const send = (e: React.FormEvent) => { e.preventDefault(); run(async () => {
    const r = await api<{ phone_masked: string; dev_code: string | null }>("/account/phone", { method: "PUT", body: { phone } });
    setPending({ masked: r.phone_masked, devCode: r.dev_code }); setPhone("");
  }); };
  const verify = (e: React.FormEvent) => { e.preventDefault(); run(async () => {
    await api("/account/phone/verify", { method: "POST", body: { code } });
    setPending(null); setCode(""); await onChange(); setMsg({ ok: true, text: "Phone number confirmed. Breach alerts will also be sent by SMS." });
  }); };
  const remove = () => run(async () => { await api("/account/phone", { method: "DELETE" }); setPending(null); await onChange(); setMsg({ ok: true, text: "Phone number removed." }); });

  return (
    <Card>
      <CardHeader><CardTitle className="text-base">SMS alerts</CardTitle>
        <CardDescription>{family ? "Family plan: get breach alerts by text message." : "SMS alerts are part of the Family plan."}</CardDescription></CardHeader>
      <CardContent className="space-y-3 text-sm">
        {msg && <Alert variant={msg.ok ? "default" : "destructive"} role={msg.ok ? "status" : "alert"}><AlertDescription>{msg.text}</AlertDescription></Alert>}
        {family && account?.phone_masked && !pending && (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p>{account.phone_masked} {account.phone_verified ? "(confirmed)" : "(not confirmed: SMS is off until you enter the code)"}</p>
            <Button variant="outline" onClick={remove}>Remove</Button>
          </div>
        )}
        {family && pending && (
          <form onSubmit={verify} className="space-y-2">
            <p>We texted a 6-digit code to {pending.masked}. It expires in 10 minutes.{pending.devCode && <> <span className="text-muted-foreground">Development: code is {pending.devCode}.</span></>}</p>
            <Label htmlFor="phone-code">Code</Label>
            <Input id="phone-code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} required value={code} onChange={(e) => setCode(e.target.value)} />
            <Button type="submit">Confirm number</Button>
          </form>
        )}
        {family && !pending && (
          <form onSubmit={send} className="flex flex-col gap-2 sm:flex-row sm:items-end">
            <div className="flex-1 space-y-2"><Label htmlFor="phone">Mobile number (international format)</Label>
              <Input id="phone" type="tel" autoComplete="tel" placeholder="+14155550123" required value={phone} onChange={(e) => setPhone(e.target.value)} /></div>
            <Button type="submit" variant="outline">{account?.phone_masked ? "Change number" : "Send code"}</Button>
          </form>
        )}
      </CardContent>
    </Card>
  );
}
