import { NextResponse } from "next/server";
import {
  hashToken,
  setAuthCookies,
  signAccessToken,
  signRefreshToken,
  verifyPassword,
} from "@/lib/auth";
import { db } from "@/prisma/db";

export async function POST(request: Request) {
  try {
    const { email, password } = await request.json();
    const normalizedEmail = email.trim().toLowerCase();
    if (!email || !password) {
      return NextResponse.json(
        { error: "Email and password required" },
        { status: 400 },
      );
    }
    const user = await db.orm.public.User.whereUnique({ email: normalizedEmail }).first();
    if (!user || !(await verifyPassword(password, user.passwordHash))) {
      return NextResponse.json(
        { error: "Invalid Credentials" },
        { status: 401 },
      );
    }
    const tokenId = crypto.randomUUID();
    const accessToken = await signAccessToken({ email: normalizedEmail, userId: user.id });
    const refreshToken = await signRefreshToken({ userId: user.id, tokenId });
    const hashedToken = await db.orm.public.RefreshToken.create({
      tokenHash: hashToken(refreshToken),
      userId: user.id,
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    });

    const response = NextResponse.json(
      {
        message: "Logged in",
        user: { id: user.id, email: user.email, name: user.name },
      },
      { status: 200 },
    );
    await setAuthCookies(accessToken, refreshToken);
    return response;
  } catch (error) {
    console.error("Login error: ", error);
    return NextResponse.json(
      { error: "Internal server error" },
      { status: 500 },
    );
  }
}
