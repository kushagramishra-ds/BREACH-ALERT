import { Badge } from "@/components/ui/badge";

export function SimulatedBadge() {
  return <Badge variant="outline" className="border-amber-500/60 text-amber-400">Simulated data</Badge>;
}

export function Attribution({ className = "" }: { className?: string }) {
  return (
    <p className={`text-xs text-muted-foreground ${className}`}>
      Breach data provided by{" "}
      <a href="https://haveibeenpwned.com" target="_blank" rel="noopener noreferrer" className="underline hover:text-foreground">
        Have I Been Pwned
      </a>
      , licensed under{" "}
      <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer" className="underline hover:text-foreground">
        CC BY 4.0
      </a>
      . A result of &ldquo;no match&rdquo; does not prove an address has never been in a breach.
    </p>
  );
}
