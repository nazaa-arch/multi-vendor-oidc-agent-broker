import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Multi-Vendor OIDC-for-Agents Identity Broker",
  description:
    "Standardized OIDC-for-Agents identity broker normalizing vendor claims and minting least-privilege MCP tokens.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
