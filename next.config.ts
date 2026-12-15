import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",
  // Las fotos de productos las descarga WhatsApp: cabeceras de caché para que se sirvan rápido.
  async headers() {
    const cache = [{ key: "Cache-Control", value: "public, max-age=86400, stale-while-revalidate=604800" }];
    const security = [
      { key: "Strict-Transport-Security", value: "max-age=15552000" },
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "X-Frame-Options", value: "DENY" },
      { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
      { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
    ];
    return [{ source: "/:path*", headers: security }, { source: "/products/:path*", headers: cache }, { source: "/brand/:path*", headers: cache }];
  },
};

export default nextConfig;
