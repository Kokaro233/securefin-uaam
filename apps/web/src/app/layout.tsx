import type { Metadata } from "next";
import { connection } from "next/server";
import "./securefin.css";
import { CipherProvider } from "./cipher/cipher";

export const metadata: Metadata = {
  title: "SecureFin",
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  await connection();
  return (
    <html lang="en">
      <body><a className="skip" href="#main">Skip to content</a><CipherProvider>{children}</CipherProvider></body>
    </html>
  );
}
