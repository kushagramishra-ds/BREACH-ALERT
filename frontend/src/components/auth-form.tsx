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
import { hardNavigate, api, errorText } from "@/lib/api";

export function AuthForm({ mode }: { mode: "login" | "register" }) {
  const params = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const register = mode === "register";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (register && password.length < 12) return setError("Use a password of at least 12 characters.");
    setBusy(true);
    try {
      await api(`/auth/${mode}`, { method: "POST", body: { email, password } });
      const next = params.get("next");
      // Full page load: drops any client state kept from before sign-in (and from other users).
      hardNavigate(next && next.startsWith("/") && !next.startsWith("//") ? next : "/");
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  }

  return (
    <main className="grid min-h-screen place-items-center p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <div className="mb-2 flex items-center gap-2"><ShieldCheck className="size-6 text-primary" aria-hidden /><span className="font-semibold">BreachAlert</span></div>
          <CardTitle>{register ? "Create your account" : "Sign in"}</CardTitle>
          <CardDescription>{register ? "Monitor your email addresses for known data breaches." : "Welcome back."}</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} className="space-y-4" noValidate>
            {error && <Alert variant="destructive" role="alert"><AlertDescription>{error}</AlertDescription></Alert>}
            <div className="space-y-2">
              <Label htmlFor="email">Email</Label>
              <Input id="email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password">Password</Label>
              <Input id="password" type="password" required autoComplete={register ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} />
              {register && <p className="text-xs text-muted-foreground">At least 12 characters.</p>}
              {!register && <p className="text-xs"><Link className="text-muted-foreground underline" href="/forgot-password">Forgot password?</Link></p>}
            </div>
            <Button type="submit" className="w-full" disabled={busy}>{busy ? "Please wait…" : register ? "Create account" : "Sign in"}</Button>
          </form>
          <p className="mt-4 text-center text-sm text-muted-foreground">
            {register ? <>Already have an account? <Link className="underline" href="/login">Sign in</Link></> : <>New here? <Link className="underline" href="/register">Create an account</Link></>}
          </p>
        </CardContent>
      </Card>
    </main>
  );
}
