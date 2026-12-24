// Site configuration. Replace the Worker placeholder after deployment.
// This file must never contain secrets, tokens, or passwords.
window.SITE_CONFIG = {
  // Placeholder: the backend Worker origin, with no trailing slash.
  apiBase: "https://REPLACE-WITH-WORKER-URL.workers.dev",

  // Current page origin works for localhost, GitHub Pages, and the final domain.
  frontendOrigin: window.location.origin,

  siteName: "StudentBuilder-IN",
  maxUploadBytes: 100 * 1024 * 1024,
  maxExpirySeconds: 3 * 24 * 60 * 60
};
