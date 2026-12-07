import { NextResponse } from "next/server";
import { challengeOf, config, cookieOptions, discover, randomString, seal } from "@/lib/oidc";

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
  res.cookies.set("oidc_tx", seal({ state, verifier }), cookieOptions(600));
  return res;
}
