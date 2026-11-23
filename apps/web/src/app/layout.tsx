import type { Metadata } from "next";
import "./securefin.css";

export const metadata: Metadata = {
  title: "SecureFin",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
      <body><a className="skip" href="#main">Skip to content</a>{children}</body>
    </html>
  );
}
