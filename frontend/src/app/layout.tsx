import type { Metadata } from "next";
import { Suspense } from "react";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import Nav from "@/components/Nav";
import "./globals.css";


export const metadata: Metadata = {
  title: "SecuriPulse · Web & API Vulnerability Scanner",
  description: "Automated, ethical web and API vulnerability scanning with CVSS scoring and AI-driven remediation.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable} h-full antialiased`}>
      <body className="flex min-h-full flex-col font-sans">
        <Suspense fallback={<div className="h-14 border-b border-white/5" />}>
          <Nav />
        </Suspense>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6">{children}</main>
        <footer className="border-t border-white/5 py-6 text-center text-xs text-muted">
          SecuriPulse · Introduction to Cyber Security project · Saad Ahmad (SP24-BCS-052) · Supervisor: Dr. Sulma Rashid
          <br />
          Scan only systems you own or have written permission to test.
        </footer>
      </body>
    </html>
  );
}
