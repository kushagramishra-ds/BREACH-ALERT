"use client";

import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, errorText, hardNavigate, type BillingInfo } from "@/lib/api";
import { useApi } from "@/lib/hooks";

export function BillingView() {
  const params = useSearchParams();
  const { data, reload } = useApi<BillingInfo>("/billing");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const returned = params.get("checkout");

  async function run(fn: () => Promise<void>) {
    setBusy(true); setMsg(null);
    try { await fn(); } catch (e) { setMsg({ ok: false, text: errorText(e) }); }
    setBusy(false);
  }
  const upgrade = () => run(async () => { const r = await api<{ checkout_url: string }>("/billing/checkout", { method: "POST" }); hardNavigate(r.checkout_url); });
  const cancel = () => run(async () => { await api("/billing/cancel", { method: "POST" }); await reload(); setMsg({ ok: true, text: "Your subscription was cancelled." }); });

  const sub = data?.subscription;
  const active = sub && (sub.status === "active" || sub.status === "past_due");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Billing</h1>
      {data?.sandbox && <Alert><AlertDescription><strong>Sandbox mode.</strong> No real money is charged and no card details are collected here.</AlertDescription></Alert>}
      {returned === "success" && <Alert role="status"><AlertDescription>Thanks. Your plan updates as soon as the payment provider confirms the payment; this can take a moment.{" "}
        <button className="underline" onClick={() => reload()}>Refresh</button></AlertDescription></Alert>}
      {returned === "cancelled" && <Alert role="status"><AlertDescription>Checkout was cancelled. You have not been charged.</AlertDescription></Alert>}
      {msg && <Alert variant={msg.ok ? "default" : "destructive"} role={msg.ok ? "status" : "alert"}><AlertDescription>{msg.text}</AlertDescription></Alert>}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Your plan: <span className="capitalize">{data?.plan ?? "…"}</span></CardTitle>
          <CardDescription>{data?.plan === "family" ? "Up to 5 watched addresses, daily automatic scans and SMS alerts." : "1 watched address, manual scans, email alerts."}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {sub && <p>Subscription: <strong>{sub.status.replace("_", " ")}</strong>{sub.cancel_at_period_end && " (ends at the end of the billing period)"}</p>}
          {sub?.status === "past_due" && <Alert variant="destructive" role="alert"><AlertDescription>The last payment failed. Update your payment method with the provider to keep the Family plan.</AlertDescription></Alert>}
          {data && !active && <><p>{data.price_label}</p><Button onClick={upgrade} disabled={busy}>Upgrade to Family</Button></>}
          {active && !sub?.cancel_at_period_end && <Button variant="outline" onClick={cancel} disabled={busy}>Cancel subscription</Button>}
          <p className="text-xs text-muted-foreground">Downgrading never deletes your data: watched addresses above the Free limit are kept, but you cannot add more and automatic scans stop.</p>
        </CardContent>
      </Card>
    </>
  );
}

export function MockCheckout() {
  const session = useSearchParams().get("session") ?? "";
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function pay(outcome: "success" | "declined") {
    setBusy(true); setMsg(null);
    try {
      await api("/billing/mock/pay", { method: "POST", body: { session_id: session, outcome } });
      if (outcome === "success") return hardNavigate("/billing?checkout=success");
      setMsg("The simulated card was declined. You have not been charged. You can try again.");
    } catch (e) { setMsg(errorText(e)); }
    setBusy(false);
  }
  return (
    <Card className="mx-auto w-full max-w-md">
      <CardHeader><CardTitle>Sandbox checkout</CardTitle><CardDescription>Simulated payment page. No real card, no real money.</CardDescription></CardHeader>
      <CardContent className="space-y-3">
        {msg && <Alert role="alert" variant="destructive"><AlertDescription>{msg}</AlertDescription></Alert>}
        <p className="text-sm">Family plan (sandbox price)</p>
        <Button className="w-full" disabled={busy || !session} onClick={() => pay("success")}>Pay (test card that succeeds)</Button>
        <Button className="w-full" variant="outline" disabled={busy || !session} onClick={() => pay("declined")}>Simulate a declined card</Button>
        <Button className="w-full" variant="ghost" onClick={() => hardNavigate("/billing?checkout=cancelled")}>Cancel</Button>
      </CardContent>
    </Card>
  );
}
