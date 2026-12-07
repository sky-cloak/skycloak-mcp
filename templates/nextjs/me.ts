import { NextRequest, NextResponse } from "next/server";
import { unseal } from "@/lib/oidc";

// Answers with the signed-in user, or 401 when nobody is signed in.
export async function GET(request: NextRequest) {
  const user = unseal<Record<string, unknown>>("session", request.cookies.get("session")?.value);
  if (!user?.sub) return NextResponse.json({ error: "not signed in" }, { status: 401 });
  return NextResponse.json(user);
}
