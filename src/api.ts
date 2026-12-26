const configuredApiBase = import.meta.env.VITE_API_BASE_URL?.trim();

export const API_BASE = (
  configuredApiBase ||
  (import.meta.env.DEV ? "https://127.0.0.1:5000" : window.location.origin)
).replace(/\/+$/, "");
