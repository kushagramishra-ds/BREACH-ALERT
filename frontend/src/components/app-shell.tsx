"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect } from "react";
import { AlertTriangle, CreditCard, LayoutDashboard, LogOut, Mail, Settings, ShieldCheck } from "lucide-react";
import { Attribution } from "@/components/attribution";
import { Button } from "@/components/ui/button";
import { hardNavigate, api, type User } from "@/lib/api";
import { useApi } from "@/lib/hooks";

const NAV = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard },
  { href: "/watches", label: "Watched emails", icon: Mail },
  { href: "/exposures", label: "Exposures", icon: AlertTriangle },
  { href: "/billing", label: "Billing", icon: CreditCard },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { data: user, error } = useApi<User>("/auth/me");

  useEffect(() => {
    if (error?.status === 401) {
      const next = pathname !== "/" ? `?next=${encodeURIComponent(location.pathname + location.search)}` : "";
      hardNavigate(`/login${next}`);
    }
  }, [error, pathname]);

  if (!user) {
    return <div className="grid min-h-screen place-items-center text-sm text-muted-foreground">{error && error.status !== 401 ? "Cannot reach the server." : "Loading…"}</div>;
  }

  async function logout() {
    try { await api("/auth/logout", { method: "POST" }); } catch { /* already expired or offline: leave anyway */ }
    hardNavigate("/login"); // full reload clears cached per-user state
  }

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <aside className="border-b border-border bg-card/40 md:w-60 md:border-b-0 md:border-r">
        <div className="flex items-center gap-2 px-4 py-4">
          <ShieldCheck className="size-6 text-primary" aria-hidden />
          <span className="text-lg font-semibold tracking-tight">BreachAlert</span>
        </div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-2 pb-2 md:flex-col md:pb-0">
          {NAV.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
            return (
              <Link key={href} href={href} aria-current={active ? "page" : undefined}
                className={`flex items-center gap-2 whitespace-nowrap rounded-md px-3 py-2 text-sm transition-colors ${active ? "bg-primary/15 text-primary" : "text-muted-foreground hover:bg-muted hover:text-foreground"}`}>
                <Icon className="size-4" aria-hidden /> {label}
              </Link>
            );
          })}
        </nav>
        <div className="hidden px-4 py-4 md:mt-8 md:block">
          <p className="truncate text-xs text-muted-foreground" title={user.email}>{user.email}</p>
          <p className="mb-2 text-xs capitalize text-muted-foreground">{user.plan} plan</p>
          <Button variant="outline" size="sm" onClick={logout}><LogOut className="size-4" /> Sign out</Button>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-border px-4 py-2 md:hidden">
          <span className="truncate text-xs text-muted-foreground">{user.email}</span>
          <Button variant="outline" size="sm" onClick={logout}><LogOut className="size-4" /> Sign out</Button>
        </header>
        <main className="mx-auto w-full max-w-5xl flex-1 space-y-6 p-4 md:p-8">{children}</main>
        <footer className="border-t border-border px-4 py-4 md:px-8"><Attribution /></footer>
      </div>
    </div>
  );
}
