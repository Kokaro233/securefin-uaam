import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  turbopack: { root: __dirname },
  output: "standalone",
  // I turned this off because the floating dev badge was covering the Sign out button in the sidebar.
  devIndicators: false,
  // I hide the "X-Powered-By: Next.js" header so the site doesn't tell everyone which framework it runs on.
  poweredByHeader: false,
};

export default nextConfig;
