
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // API health check
    if (url.pathname === "/api/health") {
      return Response.json({
        status: "online",
        service: "IntelOps API",
        virustotalConfigured: Boolean(env.VIRUSTOTAL_API_KEY)
      });
    }

    // API routes will be implemented here
    if (url.pathname.startsWith("/api/")) {
      return Response.json(
        { error: "API endpoint not implemented yet" },
        { status: 404 }
      );
    }

    // Serve the existing IntelOps dashboard
    return env.ASSETS.fetch(request);
  }
};
