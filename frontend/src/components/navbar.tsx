"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldCheck, Building2, LayoutDashboard, LogOut } from "lucide-react";
import { setStoredApiKey, useApiKey } from "@/lib/auth-store";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

export function Navbar(): React.ReactElement {
  const pathname = usePathname();
  const apiKey = useApiKey();

  return (
    <header className="sticky top-4 z-40 px-4">
      <div className="mx-auto flex h-14 max-w-5xl items-center justify-between rounded-full border border-white/[0.12] bg-[#0c1020]/75 px-3 shadow-glass backdrop-blur-2xl sm:px-4">
        <Link href="/" className="flex items-center gap-2.5 pl-1">
          <span className="flex h-8 w-8 items-center justify-center rounded-full bg-gradient-to-br from-violet-500 via-indigo-500 to-blue-500 text-white shadow-glow">
            <ShieldCheck className="h-4 w-4" />
          </span>
          <span className="font-serif text-lg font-medium tracking-tight text-slate-50">
            ScriptSentinel
          </span>
        </Link>

        <nav className="flex items-center gap-1 sm:gap-1.5">
          <Link
            href="/"
            className={cn(
              "rounded-full px-3.5 py-1.5 text-xs font-medium transition-all sm:text-sm",
              pathname === "/"
                ? "bg-white/[0.10] text-slate-50 ring-1 ring-white/[0.14]"
                : "text-slate-300 hover:bg-white/[0.06] hover:text-slate-50"
            )}
          >
            Audit Gratuit
          </Link>
          <Link
            href="/dashboard"
            className={cn(
              "inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-all sm:text-sm",
              pathname?.startsWith("/dashboard")
                ? "bg-violet-500/20 text-violet-100 ring-1 ring-violet-400/35"
                : "text-slate-300 hover:bg-white/[0.06] hover:text-slate-50"
            )}
          >
            <LayoutDashboard className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Dashboard Client</span>
            <span className="sm:hidden">Client</span>
          </Link>
          <Link
            href="/agency"
            className={cn(
              "inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition-all sm:text-sm",
              pathname?.startsWith("/agency")
                ? "bg-violet-500/20 text-violet-100 ring-1 ring-violet-400/35"
                : "text-slate-300 hover:bg-white/[0.06] hover:text-slate-50"
            )}
          >
            <Building2 className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Vue Agence</span>
            <span className="sm:hidden">Agence</span>
          </Link>

          {apiKey ? (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setStoredApiKey(null)}
              title="Déconnecter la clé API"
              className="ml-1 text-slate-300 hover:text-slate-50"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Déconnexion</span>
            </Button>
          ) : (
            <Link
              href="/#audit-gratuit"
              className="ml-1 hidden rounded-full bg-gradient-to-r from-violet-600 to-blue-600 px-4 py-1.5 text-xs font-medium text-white shadow-glow transition-all hover:from-violet-500 hover:to-blue-500 sm:inline-flex"
            >
              Audit gratuit
            </Link>
          )}
        </nav>
      </div>
    </header>
  );
}
