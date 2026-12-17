import { createHash, randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { UserRole } from "@prisma/client";

export const REFRESH_COOKIE = "martyne_refresh";

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export async function issueTokens(app: FastifyInstance, user: { id: string; role: UserRole }) {
  const accessToken = app.jwt.sign(
    { sub: user.id, role: user.role },
    { expiresIn: process.env.JWT_ACCESS_TTL ?? "15m" }
  );

  const refreshToken = randomBytes(48).toString("base64url");
  const ttlDays = Number(process.env.REFRESH_TOKEN_TTL_DAYS ?? 30);
  if (!Number.isInteger(ttlDays) || ttlDays < 1 || ttlDays > 90) {
    throw new Error("REFRESH_TOKEN_TTL_DAYS must be an integer from 1 to 90.");
  }

  await app.prisma.session.create({
    data: {
      userId: user.id,
      refreshTokenHash: hashToken(refreshToken),
      expiresAt: new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000)
    }
  });

  return { accessToken, refreshToken, expiresIn: process.env.JWT_ACCESS_TTL ?? "15m" };
}

export function setRefreshCookie(reply: import("fastify").FastifyReply, token: string) {
  reply.setCookie(REFRESH_COOKIE, token, {
    httpOnly: true,
    secure: process.env.COOKIE_SECURE === "true",
    sameSite: "strict",
    path: "/auth",
    maxAge: Number(process.env.REFRESH_TOKEN_TTL_DAYS ?? 30) * 24 * 60 * 60
  });
}
