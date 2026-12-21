"use client";

import { ExposureCard } from "@/components/exposure-card";
import { Card, CardContent } from "@/components/ui/card";
import type { Exposure } from "@/lib/api";
import { useApi } from "@/lib/hooks";

export default function ExposuresPage() {
  const { data, loading } = useApi<{ items: Exposure[] }>("/exposures");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Exposures</h1>
      <p className="text-sm text-muted-foreground">Breaches that list one of your watched addresses, with suggested next steps. Expand an item for details.</p>
      {loading ? <p className="text-sm text-muted-foreground">Loading…</p>
        : data?.items.length ? <div className="space-y-3">{data.items.map((e) => <ExposureCard key={e.id} e={e} />)}</div>
        : <Card><CardContent className="py-10 text-center text-sm text-muted-foreground">No exposures found.</CardContent></Card>}
    </>
  );
}
