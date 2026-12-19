const crypto = require("crypto");

/**
 * Single source of the JWT signing secret.
 *
 * - Production: JWT_SECRET must be set, otherwise the server refuses to start.
 *   (A hard-coded fallback in a public repository lets anyone forge tokens.)
 * - Development: if JWT_SECRET is missing, use a random per-process secret and warn.
 *   Tokens then stop working after a restart, which is acceptable locally.
 */
function loadJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (secret && secret.trim()) return secret;

  if (process.env.NODE_ENV === "production") {
    throw new Error("JWT_SECRET is not set. Refusing to start without a signing secret.");
  }

  console.warn("[security] JWT_SECRET is not set; using a random development secret.");
  return crypto.randomBytes(32).toString("hex");
}

module.exports = loadJwtSecret();
