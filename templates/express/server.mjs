import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import express from "express";

const config = {
  issuer: {{ISSUER}},
  clientId: {{CLIENT_ID}},
  redirectUri: {{REDIRECT_URI}},
  callbackPath: {{CALLBACK_PATH}},
  // Set only for a confidential app, in the environment and never in code.
  clientSecret: process.env.OIDC_CLIENT_SECRET,
  scope: "openid profile email",
  port: Number(process.env.PORT ?? {{PORT}}),
};

const secret = process.env.SESSION_SECRET ?? randomBytes(32).toString("hex");
const secure = config.redirectUri.startsWith("https:");
const trimSlash = (s) => s.replace(/\/+$/, "");
const randomString = () => randomBytes(32).toString("base64url");
const mac = (purpose, body) => createHmac("sha256", secret).update(`${purpose}.${body}`).digest();

// seal signs a value so a cookie holding it cannot be changed by the browser.
// The purpose is part of the signature and the expiry is inside the value, so
// a sealed value works only as the cookie it was made for and only until it ends.
function seal(purpose, value, maxAge) {
  const body = Buffer.from(JSON.stringify({ v: value, exp: Date.now() + maxAge * 1000 })).toString("base64url");
  return `${body}.${mac(purpose, body).toString("base64url")}`;
}

function unseal(purpose, token) {
  const [body, sig] = (token ?? "").split(".");
  if (!body || !sig) return null;
  const want = mac(purpose, body);
  const got = Buffer.from(sig, "base64url");
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null;
  try {
    const { v, exp } = JSON.parse(Buffer.from(body, "base64url").toString());
    return typeof exp === "number" && exp > Date.now() ? v : null;
  } catch {
    return null;
  }
}

function cookies(req) {
  const out = {};
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

const cookieOptions = (maxAge) => ({ httpOnly: true, sameSite: "lax", secure, path: "/", maxAge: maxAge * 1000 });

let metadata;
// discover reads the endpoints from the issuer once and keeps them.
function discover() {
  metadata ??= fetch(`${trimSlash(config.issuer)}/.well-known/openid-configuration`)
    .then(async (res) => {
      if (!res.ok) throw new Error(`discovery failed: ${res.status}`);
      const m = await res.json();
      if (trimSlash(m.issuer) !== trimSlash(config.issuer)) throw new Error("issuer mismatch");
      return m;
    })
    .catch((err) => {
      metadata = undefined;
      throw err;
    });
  return metadata;
}

const app = express();

// Starts the sign-in: sends the browser to the authorization endpoint with a
// PKCE challenge, and keeps the verifier and state in a signed cookie.
app.get("/login", async (_req, res, next) => {
  try {
    const meta = await discover();
    const state = randomString();
    const verifier = randomString();
    const url = new URL(meta.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: config.clientId,
      redirect_uri: config.redirectUri,
      scope: config.scope,
      state,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    }).toString();
    res.cookie("oidc_tx", seal("oidc_tx", { state, verifier }, 600), cookieOptions(600));
    res.redirect(url.toString());
  } catch (err) {
    next(err);
  }
});

// Finishes the sign-in: checks the state, trades the code for tokens with the
// PKCE verifier, reads the user and keeps it in a signed cookie.
app.get(config.callbackPath, async (req, res, next) => {
  try {
    if (req.query.error) return res.status(400).json({ error: String(req.query.error) });
    const tx = unseal("oidc_tx", cookies(req).oidc_tx);
    const code = req.query.code;
    if (
      !tx ||
      typeof tx.state !== "string" ||
      typeof tx.verifier !== "string" ||
      typeof code !== "string" ||
      typeof req.query.state !== "string" ||
      req.query.state !== tx.state
    ) {
      return res.status(400).json({ error: "sign-in could not be verified" });
    }

    const meta = await discover();
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: config.redirectUri,
      client_id: config.clientId,
      code_verifier: tx.verifier,
    });
    if (config.clientSecret) form.set("client_secret", config.clientSecret);
    const tokenRes = await fetch(meta.token_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form,
    });
    if (!tokenRes.ok) return res.status(502).json({ error: "the code was not accepted" });
    const tokens = await tokenRes.json();
    if (typeof tokens?.access_token !== "string" || !tokens.access_token) {
      return res.status(502).json({ error: "the token response had no access token" });
    }

    const userRes = await fetch(meta.userinfo_endpoint, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    if (!userRes.ok) return res.status(502).json({ error: "the user could not be read" });

    res.clearCookie("oidc_tx", { path: "/" });
    res.cookie("session", seal("session", await userRes.json(), 60 * 60 * 8), cookieOptions(60 * 60 * 8));
    res.redirect("/");
  } catch (err) {
    next(err);
  }
});

// Answers with the signed-in user, or 401 when nobody is signed in.
app.get("/me", (req, res) => {
  const user = unseal("session", cookies(req).session);
  if (!user?.sub) return res.status(401).json({ error: "not signed in" });
  res.json(user);
});

app.get("/", (req, res) => {
  const user = unseal("session", cookies(req).session);
  res.type("text/plain").send(user ? `Signed in as ${user.email ?? user.sub}` : "Not signed in. Go to /login.");
});

app.listen(config.port, () => console.log(`listening on port ${config.port}`));
