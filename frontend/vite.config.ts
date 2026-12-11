import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; " +
  "img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
  "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function injectCsp() {
  return {
    name: "inject-csp",
    apply: "build" as const,
    transformIndexHtml() {
      return [
        {
          tag: "meta",
          attrs: { "http-equiv": "Content-Security-Policy", content: CSP },
          injectTo: "head-prepend" as const,
        },
      ];
    },
  };
}

const API_TARGET = process.env.VITE_PROXY_TARGET || "http://127.0.0.1:8000";

const API_PREFIXES = [
  "/health",
  "/auth",
  "/scope",
  "/findings",
  "/drafts",
  "/verification",
  "/remediations",
  "/jobs",
  "/pipeline",
  "/schedules",
  "/cves",
  "/alerts",
  "/risk",
  "/detections",
  "/intel",
  "/reports",
  "/ad",
  "/password-audit",
  "/wifi",
  "/binary",
  "/plans",
  "/api",
  "/graph",
  "/users",
  "/audit",
  "/views",
  "/report-schedules",
  "/report-runs",
];

// Some paths are both API routes and SPA routes. A browser navigation
// (Accept: text/html) must receive the app shell, not the JSON API, so that
// deep links and reloads on e.g. /findings or /scope keep working; only
// programmatic API calls are proxied to the backend.
function proxyToApi() {
  return {
    target: API_TARGET,
    bypass(req: { url?: string; headers: { accept?: string } }) {
      if (req.headers.accept?.includes("text/html")) {
        return req.url;
      }
      return undefined;
    },
  };
}

const PROXY = Object.fromEntries(
  API_PREFIXES.map((prefix) => [prefix, proxyToApi()]),
);

export default defineConfig({
  plugins: [react(), injectCsp()],
  server: {
    host: "0.0.0.0",
    port: 5173,
    proxy: PROXY,
  },
  preview: {
    host: "0.0.0.0",
    port: 5173,
    strictPort: true,
    proxy: PROXY,
  },
});
