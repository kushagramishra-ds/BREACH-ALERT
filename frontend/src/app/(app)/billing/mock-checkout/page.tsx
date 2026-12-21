import { Suspense } from "react";
import { MockCheckout } from "@/components/billing-views";

export default function Page() {
  return <Suspense><MockCheckout /></Suspense>;
}
