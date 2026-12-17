import "dotenv/config";
import Fastify from "fastify";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import jwt from "@fastify/jwt";
import rateLimit from "@fastify/rate-limit";
import sensible from "@fastify/sensible";
import prismaPlugin from "./plugins/prisma.js";
import authenticatePlugin from "./plugins/authenticate.js";
import authRoutes from "./routes/auth.js";

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

async function buildServer() {
  const app = Fastify({
    logger: true,
    trustProxy: process.env.NODE_ENV === "production",
    bodyLimit: 1_048_576
  });

  await app.register(sensible);
  await app.register(cors, {
    origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",").map((value) => value.trim()) : false,
    credentials: true
  });
  await app.register(cookie);
  await app.register(jwt, { secret: required("JWT_ACCESS_SECRET") });
  await app.register(rateLimit, { global: true, max: 100, timeWindow: "1 minute" });
  await app.register(prismaPlugin);
  await app.register(authenticatePlugin);

  app.get("/health", async () => ({ status: "ok", service: "martyne99-editor-auth" }));
  await app.register(authRoutes, { prefix: "/auth" });

  app.setErrorHandler((error, request, reply) => {
    request.log.error(error);
    const status = error.statusCode && error.statusCode >= 400 ? error.statusCode : 500;
    return reply.code(status).send({
      error: status >= 500 ? "Internal Server Error" : error.name,
      message: status >= 500 ? "An unexpected error occurred." : error.message
    });
  });

  return app;
}

const start = async () => {
  const app = await buildServer();
  const port = Number(process.env.PORT ?? 3000);
  const host = process.env.HOST ?? "0.0.0.0";
  await app.listen({ port, host });
};

start().catch((error) => {
  console.error(error);
  process.exit(1);
});
