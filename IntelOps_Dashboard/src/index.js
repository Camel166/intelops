
const VT_BASE = "https://www.virustotal.com/api/v3";

const GH_OWNER = "Camel166";
const GH_REPO = "intelops";
const GH_BRANCH = "main";
const GH_BASE = `https://api.github.com/repos/${GH_OWNER}/${GH_REPO}/contents/IntelOps_Dashboard/datasets`;

const DATA_FILES = {
  ips: "ips.csv",
  domains: "domains.csv",
  hashes: "hashes.csv"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function error(message, status = 400) {
  return json({ error: message }, status);
}

function normalizeType(type) {
  const t = String(type || "").toLowerCase();

  if (["ipv4", "ipv6", "ip"].includes(t)) return "ip";
  if (t === "domain") return "domain";
  if (t === "url") return "url";
  if (["md5", "sha1", "sha256", "hash"].includes(t)) return "hash";

  return "";
}

function csvEscape(value) {
  const s = String(value ?? "");
  return /[",\r\n]/.test(s)
    ? `"${s.replace(/"/g, '""')}"`
    : s;
}

function parseCSV(text) {
  const rows = [];
  let row = [];
  let cell = "";
  let quoted = false;

  for (let i = 0; i < text.length; i++) {
    const c = text[i];

    if (quoted) {
      if (c === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') {
        quoted = false;
      } else {
        cell += c;
      }
    } else if (c === '"') {
      quoted = true;
    } else if (c === ",") {
      row.push(cell);
      cell = "";
    } else if (c === "\n") {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else if (c !== "\r") {
      cell += c;
    }
  }

  if (cell || row.length) {
    row.push(cell);
    rows.push(row);
  }

  if (rows.length && rows[0][0]?.toLowerCase() === "type") {
    rows.shift();
  }

  return rows
    .filter(r => r.length >= 2 && r[0].trim() && r[1].trim())
    .map(r => ({
      type: r[0].trim().toLowerCase(),
      value: r[1].trim()
    }));
}

function makeCSV(items) {
  const rows = ["type,value"];

  for (const item of items) {
    rows.push(
      `${csvEscape(item.type)},${csvEscape(item.value)}`
    );
  }

  return rows.join("\n") + "\n";
}

function classify(item) {
  const type = item.type.toLowerCase();

  if (type === "ipv4" || type === "ipv6") return "ips";
  if (type === "domain" || type === "url") return "domains";
  if (["md5", "sha1", "sha256"].includes(type)) return "hashes";

  return null;
}

function validIOC(type, value) {
  if (!value || value.length > 2048) return false;

  if (type === "ipv4") {
    return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(value);
  }

  if (type === "ipv6") {
    try {
      return value.includes(":") &&
        new URL(`http://[${value}]/`).hostname.length > 0;
    } catch {
      return false;
    }
  }

  if (type === "domain") {
    return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(value);
  }

  if (type === "url") {
    try {
      const u = new URL(value);
      return ["http:", "https:"].includes(u.protocol);
    } catch {
      return false;
    }
  }

  if (type === "md5") return /^[a-f0-9]{32}$/i.test(value);
  if (type === "sha1") return /^[a-f0-9]{40}$/i.test(value);
  if (type === "sha256") return /^[a-f0-9]{64}$/i.test(value);

  return false;
}

function unique(items) {
  const map = new Map();

  for (const item of items) {
    const key = `${item.type}|${item.value.toLowerCase()}`;
    if (!map.has(key)) map.set(key, item);
  }

  return [...map.values()];
}

function githubHeaders(env) {
  return {
    Authorization: `Bearer ${env.GITHUB_TOKEN}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28"
  };
}

async function githubRead(filename, env) {
  const url = `${GH_BASE}/${filename}?ref=${GH_BRANCH}`;

  const response = await fetch(url, {
    headers: githubHeaders(env)
  });

  if (!response.ok) {
    throw new Error(`GitHub could not read ${filename}: HTTP ${response.status}`);
  }

  const data = await response.json();
  const binary = atob(data.content.replace(/\n/g, ""));
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));

  return {
    items: parseCSV(new TextDecoder().decode(bytes)),
    sha: data.sha
  };
}

function encodeBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";

  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }

  return btoa(binary);
}

async function githubWrite(filename, items, env) {
  const current = await fetch(
    `${GH_BASE}/${filename}?ref=${GH_BRANCH}`,
    { headers: githubHeaders(env) }
  );

  if (!current.ok) {
    throw new Error(`Cannot retrieve GitHub file ${filename}`);
  }

  const existing = await current.json();

  const response = await fetch(
    `${GH_BASE}/${filename}`,
    {
      method: "PUT",
      headers: {
        ...githubHeaders(env),
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        message: `IntelOps: update ${filename}`,
        content: encodeBase64(makeCSV(items)),
        sha: existing.sha,
        branch: GH_BRANCH
      })
    }
  );

  if (!response.ok) {
    const details = await response.json().catch(() => ({}));
    throw new Error(
      details.message || `GitHub write failed: HTTP ${response.status}`
    );
  }

  return true;
}

async function loadAll(env) {
  const [ips, domains, hashes] = await Promise.all([
    githubRead(DATA_FILES.ips, env),
    githubRead(DATA_FILES.domains, env),
    githubRead(DATA_FILES.hashes, env)
  ]);

  const all = unique([
    ...ips.items,
    ...domains.items,
    ...hashes.items
  ]);

  return {
    ips: ips.items,
    domains: domains.items,
    hashes: hashes.items,
    all,
    counts: {
      ips: ips.items.length,
      domains: domains.items.length,
      hashes: hashes.items.length,
      total: all.length
    }
  };
}

async function saveAll(data, env) {
  await githubWrite(DATA_FILES.ips, data.ips, env);
  await githubWrite(DATA_FILES.domains, data.domains, env);
  await githubWrite(DATA_FILES.hashes, data.hashes, env);

  const combined = unique([
    ...data.ips,
    ...data.domains,
    ...data.hashes
  ]);

  await githubWrite("all.csv", combined, env);
}

function adminAuthorized(request, env) {
  const supplied = request.headers.get("X-Admin-Key") || "";

  return Boolean(env.INTEL_OPS_ADMIN_KEY) &&
    supplied.length === env.INTEL_OPS_ADMIN_KEY.length &&
    supplied === env.INTEL_OPS_ADMIN_KEY;
}

async function manageIOC(request, env, method) {
  if (!adminAuthorized(request, env)) {
    return error("Invalid admin key.", 401);
  }

  const body = await request.json().catch(() => null);

  if (!body) return error("Invalid request body.");

  const data = await loadAll(env);

  const type = String(body.type || "").toLowerCase();
  const value = String(body.value || "").trim();
  const oldType = String(body.oldType || type).toLowerCase();
  const oldValue = String(body.oldValue || value).trim();

  if (!validIOC(type, value)) {
    return error("Invalid IOC type or value.");
  }

  const target = classify({ type, value });

  if (!target) return error("Unsupported IOC type.");

  if (method === "POST") {
    const duplicate = data.all.some(
      x => x.type === type && x.value.toLowerCase() === value.toLowerCase()
    );

    if (duplicate) return error("This IOC already exists.", 409);

    data[target].push({ type, value });
  }

  if (method === "PUT" || method === "DELETE") {
    const oldTarget = classify({ type: oldType });

    if (!oldTarget) return error("Invalid original IOC type.");

    const index = data[oldTarget].findIndex(
      x => x.type === oldType &&
        x.value.toLowerCase() === oldValue.toLowerCase()
    );

    if (index < 0) return error("IOC not found.", 404);

    if (method === "DELETE") {
      data[oldTarget].splice(index, 1);
    } else {
      const duplicate = data.all.some(
        x => x.type === type &&
          x.value.toLowerCase() === value.toLowerCase() &&
          !(x.type === oldType &&
            x.value.toLowerCase() === oldValue.toLowerCase())
      );

      if (duplicate) return error("This IOC already exists.", 409);

      data[oldTarget].splice(index, 1);
      data[target].push({ type, value });
    }
  }

  data.ips = unique(data.ips);
  data.domains = unique(data.domains);
  data.hashes = unique(data.hashes);

  await saveAll(data, env);

  return json({
    success: true,
    message: "GitHub datasets updated successfully.",
    counts: {
      ips: data.ips.length,
      domains: data.domains.length,
      hashes: data.hashes.length,
      total: unique([
        ...data.ips,
        ...data.domains,
        ...data.hashes
      ]).length
    }
  });
}

async function vtFetch(path, key, init = {}) {
  const response = await fetch(`${VT_BASE}${path}`, {
    ...init,
    headers: {
      "x-apikey": key,
      ...(init.headers || {})
    }
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    return {
      ok: false,
      status: response.status,
      detail: data?.error?.message || `VirusTotal HTTP ${response.status}`
    };
  }

  return { ok: true, data };
}

function summarizeVT(data) {
  const a = data?.data?.attributes || {};
  const stats = a.last_analysis_stats || a.stats || {};

  return {
    id: data?.data?.id || null,
    type: data?.data?.type || null,
    permalink: data?.data?.id
      ? `https://www.virustotal.com/gui/${data.data.type}/${data.data.id}`
      : null,
    stats: {
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0
    },
    reputation: a.reputation ?? null,
    engines: Object.entries(a.last_analysis_results || {}).map(
      ([engine, result]) => ({
        engine,
        result: result?.result || result?.category || "—",
        category: result?.category || "—",
        method: result?.method || "—"
      })
    )
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": url.origin,
          "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, X-Admin-Key"
        }
      });
    }

    try {
      if (url.pathname === "/api/health") {
        return json({
          status: "online",
          service: "IntelOps",
          githubConfigured: Boolean(env.GITHUB_TOKEN),
          adminConfigured: Boolean(env.INTEL_OPS_ADMIN_KEY),
          virustotalConfigured: Boolean(env.VIRUSTOTAL_API_KEY)
        });
      }

      if (url.pathname === "/api/iocs" && request.method === "GET") {
        if (!env.GITHUB_TOKEN) {
          return error("GitHub token is not configured.", 503);
        }

        return json(await loadAll(env));
      }

      if (url.pathname === "/api/iocs" &&
          ["POST", "PUT", "DELETE"].includes(request.method)) {
        if (!env.GITHUB_TOKEN) {
          return error("GitHub token is not configured.", 503);
        }

        if (!env.INTEL_OPS_ADMIN_KEY) {
          return error("Admin key is not configured.", 503);
        }

        return await manageIOC(request, env, request.method);
      }

      if (url.pathname.startsWith("/api/")) {
        if (!env.VIRUSTOTAL_API_KEY) {
          return error("VirusTotal API key is not configured.", 503);
        }

        if (request.method === "GET" &&
            url.pathname === "/api/vt/lookup") {
          const type = normalizeType(url.searchParams.get("type"));
          const value = (url.searchParams.get("value") || "").trim();

          if (!type || !value) return error("Invalid indicator.");

          const id = type === "url"
            ? encodeURIComponent(
                btoa(value).replace(/\+/g, "-")
                  .replace(/\//g, "_").replace(/=+$/g, "")
              )
            : encodeURIComponent(value);

          const endpoint = type === "ip"
            ? `/ip_addresses/${id}`
            : type === "domain"
              ? `/domains/${id}`
              : type === "url"
                ? `/urls/${id}`
                : `/files/${id}`;

          const result = await vtFetch(
            endpoint,
            env.VIRUSTOTAL_API_KEY
          );

          if (!result.ok) {
            return error(result.detail, result.status);
          }

          return json({ result: summarizeVT(result.data) });
        }

        if (request.method === "POST" &&
            url.pathname === "/api/vt/files") {
          const form = await request.formData();
          const file = form.get("file");

          if (!(file instanceof File) ||
              file.size < 1 ||
              file.size > 32 * 1024 * 1024) {
            return error("File must be between 1 byte and 32 MB.");
          }

          const fd = new FormData();
          fd.append("file", file, file.name);

          const response = await fetch(`${VT_BASE}/files`, {
            method: "POST",
            headers: { "x-apikey": env.VIRUSTOTAL_API_KEY },
            body: fd
          });

          const result = await response.json().catch(() => ({}));

          if (!response.ok) {
            return error("VirusTotal upload failed.", 502);
          }

          return json({
            analysisId: result?.data?.id || null
          }, 202);
        }

      
        // Retrieve a VirusTotal file analysis report
        const match = url.pathname.match(
          /^\/api\/vt\/analysis\/([^/]+)$/
        );

        if (request.method === "GET" && match) {
          let analysisId;

          try {
            analysisId = decodeURIComponent(match[1]);
          } catch {
            return error("Invalid Analysis ID.");
          }

          if (!/^[A-Za-z0-9_=-]+$/.test(analysisId)) {
            return error("Invalid Analysis ID format.");
          }

          const result = await vtFetch(
            `/analyses/${encodeURIComponent(analysisId)}`,
            env.VIRUSTOTAL_API_KEY
          );

          if (!result.ok) {
            return error(result.detail, result.status);
          }

          const a = result.data?.data?.attributes || {};

          return json({
            status: a.status || "queued",
            stats: a.stats || null,
            results: a.results || null
          });
        }

      }

      if (url.pathname.startsWith("/api/")) {
        return error("API endpoint not found.", 404);
      }

      return env.ASSETS.fetch(request);

    } catch (err) {
      return error(err.message || "Internal server error.", 500);
    }
  }
};
