"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { api, errorText } from "@/lib/api";

function Verify() {
  const params = useSearchParams();
  const watch = params.get("watch"), token = params.get("token");
  const [result, setResult] = useState<"ok" | string | null>(null);
  const state = !watch || !token ? "This verification link is incomplete." : (result ?? "working");

  useEffect(() => {
    if (!watch || !token) return;
    let cancelled = false;
    api(`/watches/${encodeURIComponent(watch)}/verify`, { method: "POST", body: { token } })
      .then(() => !cancelled && setResult("ok"))
      .catch((e) => !cancelled && setResult(errorText(e)));
    return () => { cancelled = true; };
  }, [watch, token]);

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Verify address</h1>
      {state === "working" ? <p className="text-sm text-muted-foreground">Verifying…</p>
        : state === "ok" ? <Alert><AlertDescription>Address verified. <Link className="underline" href="/watches">Go to watched emails</Link> to run a scan.</AlertDescription></Alert>
        : <Alert variant="destructive" role="alert"><AlertDescription>{state} <Link className="underline" href="/watches">Request a new link</Link></AlertDescription></Alert>}
    </>
  );
}

export default function Page() {
  return <Suspense><Verify /></Suspense>;
}
