(() => {
  const $ = id => document.getElementById(id);
  const api = async (path, options = {}) => {
    const response = await fetch(path, options);
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
    return body;
  };
  const setMessage = (id, message, kind = "") => { const el = $(id); if (el) { el.textContent = message; el.className = `form-message ${kind}`.trim(); } };
  async function checkHealth() {
    try {
      const h = await api("/api/health");
      $("vtConnectionState").textContent = h.virustotalConfigured ? "API configured" : "Secret missing";
      $("vtConnectionState").className = `status-pill ${h.virustotalConfigured ? "connected" : "pending"}`;
      setMessage("vtMessage", h.virustotalConfigured ? "Connected to the IntelOps backend. Submit an IOC to check VirusTotal." : "Backend is running, but VIRUSTOTAL_API_KEY is not configured as a Cloudflare Worker secret.", h.virustotalConfigured ? "success" : "error");
    } catch (e) {
      $("vtConnectionState").textContent = "API unavailable";
      $("vtConnectionState").className = "status-pill pending";
      setMessage("vtMessage", `Cannot reach IntelOps API: ${e.message}` , "error");
    }
  }
  function showResult(r) {
    $("vtResultPanel").hidden = false;
    const s = r.stats || {};
    $("vtResultTitle").textContent = r.id || "VirusTotal result";
    $("vtResultMeta").textContent = r.lastAnalysisDate ? `Last analysed: ${new Date(r.lastAnalysisDate).toLocaleString()}` : "VirusTotal analysis summary";
    $("vtMalicious").textContent = s.malicious ?? 0;
    $("vtSuspicious").textContent = s.suspicious ?? 0;
    $("vtHarmless").textContent = s.harmless ?? 0;
    $("vtUndetected").textContent = s.undetected ?? 0;
    $("vtVerdict").textContent = (s.malicious || 0) > 0 ? "Malicious detections" : (s.suspicious || 0) > 0 ? "Suspicious detections" : "No malicious detections reported";
    const rows = (r.engines || []).slice(0, 100).map(x => `<tr><td>${esc(x.engine)}</td><td>${esc(x.result)}</td><td>${esc(x.category)}</td><td>${esc(x.method)}</td></tr>`).join("");
    $("vtEngineTable").innerHTML = rows || '<tr><td colspan="4">No individual engine results were returned for this indicator.</td></tr>';
    if (r.permalink) { const meta = $("vtResultMeta"); meta.textContent += " · "; const a = document.createElement("a"); a.href = r.permalink; a.target = "_blank"; a.rel = "noopener noreferrer"; a.textContent = "Open VirusTotal report"; meta.append(a); }
  }
  function esc(v) { return String(v ?? "—").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
  $("vtLookupForm")?.addEventListener("submit", async e => {
    e.preventDefault(); const btn = $("vtLookupBtn"); btn.disabled = true; btn.textContent = "Checking…"; $("vtResultPanel").hidden = true;
    try { const type = $("vtType").value, value = $("vtValue").value.trim(); const data = await api(`/api/vt/lookup?type=${encodeURIComponent(type)}&value=${encodeURIComponent(value)}`); showResult(data.result); setMessage("vtMessage", "Lookup completed. Review the engine results and validate with additional context.", "success"); }
    catch (err) { setMessage("vtMessage", err.message, "error"); }
    finally { btn.disabled = false; btn.textContent = "Search VirusTotal"; }
  });
  $("vtFileForm")?.addEventListener("submit", async e => {
    e.preventDefault(); const file = $("vtFile").files[0]; if (!file) return; const btn = $("vtFileBtn");
    if (file.size > 32 * 1024 * 1024) { setMessage("vtFileMessage", "File exceeds the 32 MB upload limit.", "error"); return; }
    btn.disabled = true; btn.textContent = "Uploading…";
    try { const fd = new FormData(); fd.append("file", file); const data = await api("/api/vt/files", { method: "POST", body: fd }); setMessage(
  "vtFileMessage",
  `File uploaded successfully! Analysis ID: ${data.analysisId || "Not returned"}`,
  "success"
); }
    catch (err) { setMessage("vtFileMessage", err.message, "error"); }
    finally { btn.disabled = false; btn.textContent = "Upload for analysis"; }
  });
  checkHealth();
  
  
  // FILE UPLOAD HANDLER
  $("vtFileForm")?.addEventListener("submit", async e => {
    e.preventDefault();

    const file = $("vtFile").files[0];
    if (!file) return;

    const btn = $("vtFileBtn");

    if (file.size > 32 * 1024 * 1024) {
      setMessage("vtFileMessage", "File exceeds the 32 MB upload limit.", "error");
      return;
    }

    btn.disabled = true;
    btn.textContent = "Uploading...";

    try {
      const fd = new FormData();
      fd.append("file", file);

      const data = await api("/api/vt/files", {
        method: "POST",
        body: fd
      });

      if (!data.analysisId) {
        throw new Error("VirusTotal did not return an Analysis ID.");
      }

      $("vtAnalysisId").value = data.analysisId;

      setMessage(
        "vtFileMessage",
        `File uploaded successfully! Analysis ID: ${data.analysisId}`,
        "success"
      );

      setMessage(
        "vtAnalysisMessage",
        "Analysis ID filled automatically. Click Get Analysis Report.",
        "success"
      );

    } catch (err) {
      setMessage("vtFileMessage", err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Upload for analysis";
    }
  });


  // CHECK ANALYSIS ID HANDLER
  $("vtAnalysisForm")?.addEventListener("submit", async e => {
    e.preventDefault();

    const id = $("vtAnalysisId").value.trim();
    const btn = $("vtAnalysisBtn");

    if (!id) {
      setMessage("vtAnalysisMessage", "Enter an Analysis ID.", "error");
      return;
    }

    btn.disabled = true;
    btn.textContent = "Checking report...";

    try {
      const data = await api(
        `/api/vt/analysis/${encodeURIComponent(id)}`
      );

      if (data.status !== "completed") {
        setMessage(
          "vtAnalysisMessage",
          `Analysis status: ${data.status || "queued"}. Wait briefly and try again.`,
          "success"
        );
        return;
      }

      const engines = Object.entries(data.results || {}).map(
        ([engine, result]) => ({
          engine,
          result: result?.result || result?.category || "—",
          category: result?.category || "—",
          method: result?.method || "—"
        })
      );

      showResult({
        id: "Uploaded file analysis",
        stats: data.stats || {},
        engines,
        permalink: null
      });

      setMessage(
        "vtAnalysisMessage",
        `Analysis completed! ${engines.length} engine results retrieved.`,
        "success"
      );

    } catch (err) {
      setMessage("vtAnalysisMessage", err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Get Analysis Report";
    }
  });

  checkHealth();

})();
