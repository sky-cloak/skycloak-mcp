import { NextRequest, NextResponse } from "next/server";
import { config, cookieOptions, discover, seal, unseal } from "@/lib/oidc";

const fail = (message: string, status: number) => NextResponse.json({ error: message }, { status });

// Finishes the sign-in: checks the state, trades the code for tokens with the
// PKCE verifier, reads the user and keeps it in a signed cookie.
export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  if (params.get("error")) return fail(params.get("error") as string, 400);

  const tx = unseal<{ state?: unknown; verifier?: unknown }>("oidc_tx", request.cookies.get("oidc_tx")?.value);
  const code = params.get("code");
  const state = params.get("state");
  if (!tx || typeof tx.state !== "string" || typeof tx.verifier !== "string" || !code || !state || state !== tx.state) return fail("sign-in could not be verified", 400);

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
  if (!tokenRes.ok) return fail("the code was not accepted", 502);
  const tokens = (await tokenRes.json()) as { access_token?: unknown };
  if (typeof tokens?.access_token !== "string" || !tokens.access_token) return fail("the token response had no access token", 502);

  const userRes = await fetch(meta.userinfo_endpoint, {
    headers: { authorization: `Bearer ${tokens.access_token}` },
  });
  if (!userRes.ok) return fail("the user could not be read", 502);
  const user = await userRes.json();

  const res = NextResponse.redirect(new URL("/", config.redirectUri));
  res.cookies.set("session", seal("session", user, 60 * 60 * 8), cookieOptions(60 * 60 * 8));
  res.cookies.delete("oidc_tx");
  return res;
}
