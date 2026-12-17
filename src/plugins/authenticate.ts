import type { FastifyPluginAsync } from "fastify";

const authenticatePlugin: FastifyPluginAsync = async (app) => {
  app.decorate("authenticate", async (request, reply) => {
    try {
      await request.jwtVerify();
      request.authUser = { sub: request.user.sub, role: request.user.role };
    } catch {
      reply.code(401).send({ error: "Unauthorized", message: "A valid access token is required." });
    }
  });
};

export default authenticatePlugin;
