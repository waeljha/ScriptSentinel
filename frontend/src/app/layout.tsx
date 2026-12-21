import React from "react";
import type { Metadata } from "next";
import { DM_Sans, Manrope, Space_Grotesk } from "next/font/google";
import "./globals.css";
import { AppShell } from "@/components/shell/app-shell";
import { WorkspaceProvider } from "@/components/shell/workspace-context";

const dmSans = DM_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-dm-sans",
  display: "swap",
});

const manrope = Manrope({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700", "800"],
  variable: "--font-manrope",
  display: "swap",
});

const spaceGrotesk = Space_Grotesk({
  subsets: ["latin"],
  weight: ["500", "600", "700"],
  variable: "--font-space-grotesk",
  display: "swap",
});

export const metadata: Metadata = {
  title: "ScriptSentinel — La santé de votre boutique Shopify, en un regard",
  description:
    "Détection de Checkout Hijacking, audit Shopify Script Tags du 1er mars 2027, intégrité SHA-256, AI Readiness et preuve vidéo WebM pour marchands et agences Shopify.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}): React.ReactElement {
  return (
    <html
      lang="fr"
      className={`dark ${dmSans.variable} ${manrope.variable} ${spaceGrotesk.variable}`}
    >
      <body className="min-h-screen antialiased selection:bg-[#83f0bd]/25 selection:text-[#eef5f1]">
        <WorkspaceProvider>
          <AppShell>{children}</AppShell>
        </WorkspaceProvider>
      </body>
    </html>
  );
}
