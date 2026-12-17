import fp from "fastify-plugin";
import type { FastifyPluginAsync } from "fastify";

const authenticatePlugin: FastifyPluginAsync = async (app) => {
  app.decorate("authenticate", async (request, reply) => {
    try {
      await request.jwtVerify();
      request.authUser = { sub: request.user.sub, role: request.user.role };
    } catch {
      return reply.code(401).send({ error: "Unauthorized", message: "A valid access token is required." });
    }
  });
};

// Decorate the parent Fastify scope so sibling route plugins can use the hook.
export default fp(authenticatePlugin, { name: "authenticate-plugin" });
