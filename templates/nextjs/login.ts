import { NextResponse } from "next/server";
import { challengeOf, config, cookieOptions, discover, randomString, seal } from "@/lib/oidc";

// This route must run on every request, never once at build time.
export const dynamic = "force-dynamic";

// Starts the sign-in: sends the browser to the authorization endpoint with a
// PKCE challenge, and keeps the verifier and state in a signed cookie.
export async function GET() {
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
    code_challenge: challengeOf(verifier),
    code_challenge_method: "S256",
  }).toString();
  const res = NextResponse.redirect(url);
  res.cookies.set("oidc_tx", seal("oidc_tx", { state, verifier }, 600), cookieOptions(600));
  return res;
}
