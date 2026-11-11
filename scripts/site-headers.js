// Security headers for the public site. build-static.js writes them into the Vercel config and
// serve.js sends the same ones locally, so what you test is what ships.
//
// The pages use inline scripts and styles, so script-src and style-src still allow 'unsafe-inline'.
// Everything else is closed: no framing, no plugins, no outside scripts, connections only to the
// same site, and fonts only from Google Fonts. Moving to hashes needs the inline handlers rewritten.
export const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "media-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

export const SITE_HEADERS = {
  "Content-Security-Policy": CSP,
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Opener-Policy": "same-origin",
};
