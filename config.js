// Site configuration.
// This file must never contain secrets, tokens, or passwords.
window.SITE_CONFIG = {
  // Backend Worker origin, with no trailing slash.
  apiBase: "https://studentbuilder-api.moonlightsword4128.workers.dev",

  // Current page origin works for localhost, GitHub Pages, and the final domain.
  frontendOrigin: window.location.origin,

  siteName: "StudentBuilder-IN",
  maxUploadBytes: 100 * 1024 * 1024,
  maxExpirySeconds: 3 * 24 * 60 * 60
};
