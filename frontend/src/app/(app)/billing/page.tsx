import { Suspense } from "react";
import { BillingView } from "@/components/billing-views";

export default function Page() {
  return <Suspense><BillingView /></Suspense>;
}
