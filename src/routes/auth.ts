import type { FastifyPluginAsync } from "fastify";
import argon2 from "argon2";
import { REFRESH_COOKIE, hashToken, issueTokens, setRefreshCookie } from "../lib/tokens.js";

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const authRoutes: FastifyPluginAsync = async (app) => {
  app.post("/register", {
    config: { rateLimit: { max: 5, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const body = request.body as { email?: unknown; password?: unknown } | null;
    const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body?.password === "string" ? body.password : "";

    if (!emailPattern.test(email) || email.length > 254) {
      return reply.code(400).send({ error: "Invalid email address." });
    }
    if (password.length < 12 || password.length > 128) {
      return reply.code(400).send({ error: "Password must be between 12 and 128 characters." });
    }

    const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
    try {
      const user = await app.prisma.user.create({ data: { email, passwordHash } });
      return reply.code(201).send({
        user: { id: user.id, email: user.email, role: user.role }
      });
    } catch (error) {
      if (typeof error === "object" && error !== null && "code" in error && error.code === "P2002") {
        return reply.code(409).send({ error: "An account with this email already exists." });
      }
      throw error;
    }
  });

  app.post("/login", {
    config: { rateLimit: { max: 8, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const body = request.body as { email?: unknown; password?: unknown } | null;
    const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body?.password === "string" ? body.password : "";
    const user = await app.prisma.user.findUnique({ where: { email } });

    if (!user || !user.isActive || !(await argon2.verify(user.passwordHash, password))) {
      return reply.code(401).send({ error: "Invalid email or password." });
    }

    const tokens = await issueTokens(app, user);
    setRefreshCookie(reply, tokens.refreshToken);
    return reply.send({
      accessToken: tokens.accessToken,
      tokenType: "Bearer",
      expiresIn: tokens.expiresIn,
      user: { id: user.id, email: user.email, role: user.role }
    });
  });

  app.post("/refresh", {
    config: { rateLimit: { max: 20, timeWindow: "15 minutes" } }
  }, async (request, reply) => {
    const token = request.cookies[REFRESH_COOKIE];
    if (!token) return reply.code(401).send({ error: "Refresh session required." });

    const tokenHash = hashToken(token);
    const session = await app.prisma.session.findUnique({
      where: { refreshTokenHash: tokenHash },
      include: { user: true }
    });

    if (!session || session.revokedAt || session.expiresAt <= new Date() || !session.user.isActive) {
      reply.clearCookie(REFRESH_COOKIE, { path: "/auth" });
      return reply.code(401).send({ error: "Refresh session is invalid or expired." });
    }

    const next = await app.prisma.$transaction(async (tx) => {
      const revoked = await tx.session.updateMany({
        where: { id: session.id, revokedAt: null, expiresAt: { gt: new Date() } },
        data: { revokedAt: new Date() }
      });
      if (revoked.count !== 1) return null;
      const refreshToken = (await import("node:crypto")).randomBytes(48).toString("base64url");
      const accessToken = app.jwt.sign(
        { sub: session.user.id, role: session.user.role },
        { expiresIn: process.env.JWT_ACCESS_TTL ?? "15m" }
      );
      await tx.session.create({
        data: {
          userId: session.user.id,
          refreshTokenHash: hashToken(refreshToken),
          expiresAt: new Date(Date.now() + Number(process.env.REFRESH_TOKEN_TTL_DAYS ?? 30) * 86400000)
        }
      });
      return { refreshToken, accessToken };
    });

    if (!next) {
      reply.clearCookie(REFRESH_COOKIE, { path: "/auth" });
      return reply.code(401).send({ error: "Refresh session has already been used or revoked." });
    }
    setRefreshCookie(reply, next.refreshToken);
    return reply.send({ accessToken: next.accessToken, tokenType: "Bearer", expiresIn: process.env.JWT_ACCESS_TTL ?? "15m" });
  });

  app.post("/logout", async (request, reply) => {
    const token = request.cookies[REFRESH_COOKIE];
    if (token) {
      await app.prisma.session.updateMany({
        where: { refreshTokenHash: hashToken(token), revokedAt: null },
        data: { revokedAt: new Date() }
      });
    }
    reply.clearCookie(REFRESH_COOKIE, { path: "/auth" });
    return reply.code(204).send();
  });

  app.get("/me", { preHandler: app.authenticate }, async (request, reply) => {
    const user = await app.prisma.user.findUnique({
      where: { id: request.authUser!.sub },
      select: { id: true, email: true, role: true, createdAt: true }
    });
    if (!user) return reply.code(404).send({ error: "User not found." });
    return reply.send({ user });
  });
};

export default authRoutes;
