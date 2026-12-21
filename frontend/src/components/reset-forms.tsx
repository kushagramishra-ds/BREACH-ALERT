"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, api, errorText } from "@/lib/api";

function Shell({ title, desc, children }: { title: string; desc: string; children: React.ReactNode }) {
  return (
    <main className="grid min-h-screen place-items-center p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <div className="mb-2 flex items-center gap-2"><ShieldCheck className="size-6 text-primary" aria-hidden /><span className="font-semibold">BreachAlert</span></div>
          <CardTitle>{title}</CardTitle><CardDescription>{desc}</CardDescription>
        </CardHeader>
        <CardContent>{children}<p className="mt-4 text-center text-sm text-muted-foreground"><Link className="underline" href="/login">Back to sign in</Link></p></CardContent>
      </Card>
    </main>
  );
}

export function ForgotPasswordForm() {
  const [email, setEmail] = useState("");
  const [done, setDone] = useState<{ devToken: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault(); setError(null); setBusy(true);
    try {
      const r = await api<{ dev_reset_token: string | null }>("/auth/password-reset/request", { method: "POST", body: { email } });
      setDone({ devToken: r.dev_reset_token });
    } catch (err) { setError(errorText(err)); }
    setBusy(false);
  }

  return (
    <Shell title="Reset your password" desc="We will email you a link if an account exists for this address.">
      {done ? (
        <Alert role="status"><AlertDescription>
          If an account exists for that address, a reset link is on its way. It expires in 30 minutes.
          {done.devToken && <> <Link className="underline" href={`/reset-password?token=${done.devToken}`}>Development: open the reset link</Link>.</>}
        </AlertDescription></Alert>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          {error && <Alert variant="destructive" role="alert"><AlertDescription>{error}</AlertDescription></Alert>}
          <div className="space-y-2"><Label htmlFor="email">Email</Label><Input id="email" type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} /></div>
          <Button type="submit" className="w-full" disabled={busy}>{busy ? "Please wait…" : "Send reset link"}</Button>
        </form>
      )}
    </Shell>
  );
}

export function ResetPasswordForm() {
  const token = useSearchParams().get("token") ?? "";
  const [pw, setPw] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState(false);
  const [linkDead, setLinkDead] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault(); setError(null); setLinkDead(false);
    if (pw.length < 12) return setError("Use a password of at least 12 characters.");
    setBusy(true);
    try { await api("/auth/password-reset/confirm", { method: "POST", body: { token, new_password: pw } }); setOk(true); }
    catch (err) { setError(errorText(err)); setLinkDead(err instanceof ApiError && err.status === 400); }  // other errors (e.g. breached password): the link still works
    setBusy(false);
  }

  return (
    <Shell title="Choose a new password" desc="All devices will be signed out after the change.">
      {ok ? <Alert role="status"><AlertDescription>Password changed. <Link className="underline" href="/login">Sign in</Link> with your new password.</AlertDescription></Alert>
        : !token ? <Alert variant="destructive" role="alert"><AlertDescription>This reset link is incomplete. <Link className="underline" href="/forgot-password">Request a new one</Link>.</AlertDescription></Alert>
        : (
          <form onSubmit={submit} className="space-y-4">
            {error && <Alert variant="destructive" role="alert"><AlertDescription>{error}{linkDead && <> <Link className="underline" href="/forgot-password">Request a new link</Link></>}</AlertDescription></Alert>}
            <div className="space-y-2"><Label htmlFor="pw">New password</Label><Input id="pw" type="password" required autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} /><p className="text-xs text-muted-foreground">At least 12 characters.</p></div>
            <Button type="submit" className="w-full" disabled={busy}>{busy ? "Please wait…" : "Change password"}</Button>
          </form>
        )}
    </Shell>
  );
}

export function VerifyEmail() {
  const token = useSearchParams().get("token") ?? "";
  const [pw, setPw] = useState("");
  const [state, setState] = useState<"form" | "ok" | "bad">(token ? "form" : "bad");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // The link alone does nothing (mail scanners that open links cannot use it up): the person must choose a password,
  // which replaces whatever anyone else submitted when registering this address.
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setError(null);
    if (pw.length < 12) return setError("Use a password of at least 12 characters.");
    setBusy(true);
    try { await api("/auth/verify-email", { method: "POST", body: { token, password: pw } }); setState("ok"); }
    catch (err) { if (err instanceof ApiError && err.status === 400) setState("bad"); else setError(errorText(err)); }
    setBusy(false);
  }

  return (
    <Shell title="Confirm your email" desc="Choose your password to finish creating the account.">
      {state === "form" && (
        <form onSubmit={submit} className="space-y-4">
          {error && <Alert variant="destructive" role="alert"><AlertDescription>{error}</AlertDescription></Alert>}
          <div className="space-y-2"><Label htmlFor="pw">Password</Label><Input id="pw" type="password" required autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} /><p className="text-xs text-muted-foreground">At least 12 characters.</p></div>
          <Button type="submit" className="w-full" disabled={busy}>{busy ? "Please wait…" : "Confirm email"}</Button>
        </form>
      )}
      {state === "ok" && <Alert role="status"><AlertDescription>Email confirmed. <Link className="underline" href="/login">Sign in</Link>.</AlertDescription></Alert>}
      {state === "bad" && <Alert variant="destructive" role="alert"><AlertDescription>This confirmation link is invalid or has expired. Try to sign in to request a new one.</AlertDescription></Alert>}
    </Shell>
  );
}
