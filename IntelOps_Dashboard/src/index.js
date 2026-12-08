const VT_BASE = "https://www.virustotal.com/api/v3";
const MAX_FILE_BYTES = 32 * 1024 * 1024;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}
function cleanError(message, status = 400) { return json({ error: message }, status); }
function normalizeType(type) {
  const t = String(type || "").toLowerCase();
  return ["ip", "ipv4", "ipv6"].includes(t) ? "ip" : ["domain"].includes(t) ? "domain" : ["url"].includes(t) ? "url" : ["hash", "md5", "sha1", "sha256", "file"].includes(t) ? "hash" : "";
}
function validIndicator(type, value) {
  if (!value || value.length > 2048) return false;
  if (type === "hash") return /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value);
  if (type === "ip") {
    if (value.includes(":")) { try { new URL(`http://[${value}]/`); return true; } catch (_) { return false; } }
    return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value);
  }
  if (type === "domain") return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(value);
  if (type === "url") { try { const u = new URL(value); return ["http:", "https:"].includes(u.protocol); } catch (_) { return false; } }
  return false;
}
async function vtFetch(path, key, init = {}) {
  const response = await fetch(`${VT_BASE}${path}`, {
    ...init,
    headers: { "x-apikey": key, ...(init.headers || {}) }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = data?.error?.message || `VirusTotal returned HTTP ${response.status}`;
    return { ok: false, status: response.status, detail };
  }
  return { ok: true, data };
}
function summarize(data) {
  const a = data?.data?.attributes || {};
  const stats = a.last_analysis_stats || a.stats || {};
  const engines = Object.entries(a.last_analysis_results || {}).map(([engine, result]) => ({
    engine, result: result?.result || result?.category || "—", category: result?.category || "—", method: result?.method || "—"
  })).sort((x, y) => x.engine.localeCompare(y.engine));
  return {
    id: data?.data?.id || null,
    type: data?.data?.type || null,
    permalink: data?.data?.links?.self ? `https://www.virustotal.com/gui/${data.data.type}/${data.data.id}` : null,
    stats: { malicious: stats.malicious || 0, suspicious: stats.suspicious || 0, harmless: stats.harmless || 0, undetected: stats.undetected || 0 },
    reputation: a.reputation ?? null,
    lastAnalysisDate: a.last_analysis_date ? new Date(a.last_analysis_date * 1000).toISOString() : null,
    engines
  };
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/health") {
      return json({ status: "online", service: "IntelOps API", virustotalConfigured: Boolean(env.VIRUSTOTAL_API_KEY) });
    }
    if (url.pathname.startsWith("/api/")) {
      if (!env.VIRUSTOTAL_API_KEY) return cleanError("VirusTotal API key is not configured on the Worker. Add the VIRUSTOTAL_API_KEY secret in Cloudflare.", 503);
      if (request.method === "GET" && url.pathname === "/api/vt/lookup") {
        const type = normalizeType(url.searchParams.get("type"));
        const value = (url.searchParams.get("value") || "").trim();
        if (!type || !validIndicator(type, value)) return cleanError("Invalid indicator. Provide a valid IP, domain, HTTP(S) URL or MD5/SHA1/SHA256 hash.");
        const id = type === "url" ? btoa(String.fromCharCode(...new TextEncoder().encode(value))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "") : encodeURIComponent(value);
        const endpoint = type === "ip" ? `/ip_addresses/${id}` : type === "domain" ? `/domains/${id}` : type === "url" ? `/urls/${id}` : `/files/${id}`;
        const result = await vtFetch(endpoint, env.VIRUSTOTAL_API_KEY);
        if (!result.ok) return cleanError(result.detail, result.status === 404 ? 404 : result.status === 429 ? 429 : 502);
        return json({ result: summarize(result.data) });
      }
      if (request.method === "POST" && url.pathname === "/api/vt/files") {
        const form = await request.formData().catch(() => null);
        const file = form?.get("file");
        if (!(file instanceof File)) return cleanError("Choose a file to upload.");
        if (file.size < 1 || file.size > MAX_FILE_BYTES) return cleanError("File must be between 1 byte and 32 MB.");
        const upstream = await fetch(`${VT_BASE}/files`, { method: "POST", headers: { "x-apikey": env.VIRUSTOTAL_API_KEY }, body: (() => { const fd = new FormData(); fd.append("file", file, file.name); return fd; })() });
        const data = await upstream.json().catch(() => ({}));
        if (!upstream.ok) return cleanError(data?.error?.message || `VirusTotal upload failed (HTTP ${upstream.status}).`, upstream.status === 429 ? 429 : 502);
        return json({ analysisId: data?.data?.id || null, message: "File submitted. Analysis may take a short time; use the analysis ID to retrieve the report." }, 202);
      }
      const analysisMatch = url.pathname.match(/^\/api\/vt\/analysis\/([A-Za-z0-9_%=+-]+)$/);
      if (request.method === "GET" && analysisMatch) {
        const analysisId = decodeURIComponent(analysisMatch[1]);
        const result = await vtFetch(`/analyses/${encodeURIComponent(analysisId)}`, env.VIRUSTOTAL_API_KEY);
        if (!result.ok) return cleanError(result.detail, result.status === 429 ? 429 : 502);
        const a = result.data?.data?.attributes || {};
        return json({ status: a.status || "queued", stats: a.stats || null, results: a.results || null, analysisId: analysisMatch[1] });
      }
      return cleanError("API endpoint not found.", 404);
    }
    return env.ASSETS.fetch(request);
  }
};
