import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const config = {
  issuer: {{ISSUER}},
  clientId: {{CLIENT_ID}},
  redirectUri: {{REDIRECT_URI}},
  // Set only for a confidential app, in the environment and never in code.
  clientSecret: process.env.OIDC_CLIENT_SECRET,
  scope: "openid profile email",
};

type Metadata = {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
};

const trimSlash = (s: string) => s.replace(/\/+$/, "");

let metadata: Promise<Metadata> | undefined;

// discover reads the endpoints from the issuer once and keeps them.
export function discover(): Promise<Metadata> {
  if (!metadata) {
    metadata = fetch(`${trimSlash(config.issuer)}/.well-known/openid-configuration`)
      .then(async (res) => {
        if (!res.ok) throw new Error(`discovery failed: ${res.status}`);
        const m = (await res.json()) as Metadata;
        if (trimSlash(m.issuer) !== trimSlash(config.issuer)) throw new Error("issuer mismatch");
        return m;
      })
      .catch((err) => {
        metadata = undefined;
        throw err;
      });
  }
  return metadata;
}

export const randomString = () => randomBytes(32).toString("base64url");
export const challengeOf = (verifier: string) => createHash("sha256").update(verifier).digest("base64url");

// The secret lives on globalThis so every route in a dev server shares it.
const g = globalThis as unknown as { __oidcSecret?: string };
g.__oidcSecret ??= process.env.SESSION_SECRET ?? randomBytes(32).toString("hex");
const secret = g.__oidcSecret;

const mac = (body: string) => createHmac("sha256", secret).update(body).digest();

// seal signs a value so a cookie holding it cannot be changed by the browser.
export function seal(value: unknown): string {
  const body = Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${body}.${mac(body).toString("base64url")}`;
}

export function unseal<T>(token: string | undefined): T | null {
  if (!token) return null;
  const [body, sig] = token.split(".");
  if (!body || !sig) return null;
  const want = mac(body);
  const got = Buffer.from(sig, "base64url");
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null;
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString()) as T;
  } catch {
    return null;
  }
}

export const cookieOptions = (maxAge: number) => ({
  httpOnly: true,
  sameSite: "lax" as const,
  secure: config.redirectUri.startsWith("https:"),
  path: "/",
  maxAge,
});
