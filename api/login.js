// Vercel serverless function — /api/login
// Verifies username + password against LOGIN_USER and LOGIN_PASSWORD env vars.
// Credentials are NEVER committed; they live only in Vercel env settings.
//
// Returns:
//   200 { ok: true }                    — match
//   401 { ok: false, error: ... }       — mismatch
//   500 { ok: false, error: ... }       — env vars not set on the deploy
//   405 { ok: false, error: ... }       — non-POST method

const crypto = require("crypto");

function safeEq(a, b) {
  const ab = Buffer.from(String(a), "utf8");
  const bb = Buffer.from(String(b), "utf8");
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const expectedUser = process.env.LOGIN_USER;
  const expectedPass = process.env.LOGIN_PASSWORD;
  if (!expectedUser || !expectedPass) {
    return res.status(500).json({
      ok: false,
      error: "Server misconfigured: LOGIN_USER or LOGIN_PASSWORD not set",
    });
  }

  // Vercel parses JSON bodies automatically when Content-Type: application/json,
  // but be defensive in case a client sends a string or no body.
  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); } catch { body = {}; }
  }
  if (!body || typeof body !== "object") body = {};

  const username = typeof body.username === "string" ? body.username : "";
  const password = typeof body.password === "string" ? body.password : "";

  const userOk = safeEq(username, expectedUser);
  const passOk = safeEq(password, expectedPass);
  if (!userOk || !passOk) {
    return res.status(401).json({ ok: false, error: "Incorrect credentials" });
  }

  return res.status(200).json({ ok: true });
};
