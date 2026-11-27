import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  turbopack: { root: __dirname },
  output: "standalone",
  // I turned this off because the floating dev badge was covering the Sign out button in the sidebar.
  devIndicators: false,
};

export default nextConfig;
