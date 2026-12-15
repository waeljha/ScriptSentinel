import React from "react";
import type { Metadata } from "next";
import { Inter, Newsreader } from "next/font/google";
import "./globals.css";
import { Navbar } from "@/components/navbar";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-sans",
  display: "swap",
});

const newsreader = Newsreader({
  subsets: ["latin"],
  variable: "--font-serif",
  display: "swap",
  style: ["normal", "italic"],
});

export const metadata: Metadata = {
  title: "ScriptSentinel — Surveillance synthétique Shopify Zero-Footprint",
  description:
    "Détection de Checkout Hijacking, audit Shopify Script Tags du 1er mars 2027, intégrité SHA-256 et preuve vidéo WebM pour marchands et agences Shopify.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}): React.ReactElement {
  return (
    <html lang="fr" className={`${inter.variable} ${newsreader.variable}`}>
      <body className="min-h-screen flex flex-col bg-[#fbfbfd] text-[#12141c]">
        <Navbar />
        <main className="flex-1">{children}</main>
        <footer className="bg-wren-night text-slate-300 py-16 mt-20">
          <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-6 px-4 text-xs sm:flex-row sm:px-6 lg:px-8">
            <div className="flex flex-col items-center sm:items-start gap-1.5">
              <span className="font-serif text-2xl font-normal text-white">
                ScriptSentinel
              </span>
              <p className="text-slate-400">
                © {new Date().getFullYear()} ScriptSentinel — Surveillance
                synthétique Shopify Zero-Footprint (Mobile 390×844 &amp; Desktop
                1280×800).
              </p>
            </div>
            <p className="text-slate-400 text-center sm:text-right max-w-md">
              Arrêt strict avant paiement • Protection Anti-SSRF • Prêt pour
              l&apos;échéance Script Tags du 1er mars 2027.
            </p>
          </div>
        </footer>
      </body>
    </html>
  );
}
