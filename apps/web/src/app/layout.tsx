import type { Metadata } from "next";
import "./securefin.css";
import { CipherProvider } from "./cipher/cipher";

export const metadata: Metadata = {
  title: "SecureFin",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
      <body><a className="skip" href="#main">Skip to content</a><CipherProvider>{children}</CipherProvider></body>
    </html>
  );
}
