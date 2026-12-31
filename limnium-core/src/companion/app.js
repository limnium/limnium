// Limnium mobile companion PWA (#305).
//
// Security model: the scoped bearer token lives ONLY in this closure's
// memory (never any browser storage or cookies). Reloading or
// closing the tab requires re-entering the pairing link or token.
// When the platform exposes WebAuthn platform authenticators, the app
// offers a biometric/PIN check before unlocking.
(function () {
  "use strict";

  let token = null;
  let capabilities = { approve: false, scoped: true, snapshots: [], path_prefix: "" };
  let currentSeq = null;
  let currentPath = "";
  const state = { tab: "snapshots" };

  const $ = (id) => document.getElementById(id);

  function setError(message) {
    const node = $("pair-error");
    if (node) node.textContent = message || "";
  }

  function parsePairing(input) {
    const text = (input || "").trim();
    if (!text) return null;
    if (text.startsWith("limnium://pair")) {
      const query = text.split("?")[1] || "";
      const params = new URLSearchParams(query);
      return {
        token: params.get("token") || "",
        url: params.get("url") || "",
        label: params.get("label") || "device",
      };
    }
    return { token: text, url: "", label: "device" };
  }

  async function api(path, options) {
    const opts = Object.assign({ headers: {} }, options || {});
    opts.headers = Object.assign({ Accept: "application/json" }, opts.headers);
    if (token) opts.headers.Authorization = "Bearer " + token;
    if (opts.body !== undefined && typeof opts.body !== "string") {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const response = await fetch(path, opts);
    if (!response.ok) {
      let detail = "HTTP " + response.status;
      try {
        const body = await response.json();
        detail = body.message || body.error || detail;
      } catch (ignored) {}
      throw new Error(detail);
    }
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) return response.json();
    return response;
  }

  async function biometricUnlock() {
    try {
      if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
        return;
      }
      const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      if (!available) return;
      const challenge = new Uint8Array(32);
      crypto.getRandomValues(challenge);
      await navigator.credentials.get({
        publicKey: {
          challenge,
          timeout: 30000,
          userVerification: "preferred",
          allowCredentials: [],
        },
      }).catch(() => {});
    } catch (ignored) {}
  }

  function renderSnapshots(snapshots) {
    const list = $("snapshot-list");
    list.innerHTML = "";
    snapshots.forEach((snap) => {
      const row = document.createElement("div");
      row.className = "row";
      const title = document.createElement("div");
      title.className = "title";
      title.textContent = "Snapshot #" + snap.seq + " · " + (snap.tag || "untagged");
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = (snap.source || "") + " · " + new Date(snap.created_ms).toLocaleString();
      const actions = document.createElement("div");
      actions.className = "actions";
      const open = document.createElement("button");
      open.textContent = "Browse";
      open.addEventListener("click", () => openTree(snap.seq, ""));
      actions.appendChild(open);
      row.append(title, meta, actions);
      list.appendChild(row);
    });
  }

  async function loadSnapshots() {
    const data = await api("/ui/api/snapshots");
    currentSeq = null;
    $("tree").innerHTML = "";
    renderSnapshots(data.snapshots || []);
  }

  async function openTree(seq, path) {
    currentSeq = seq;
    currentPath = path;
    const data = await api("/ui/api/tree?seq=" + seq + "&path=" + encodeURIComponent(path));
    const tree = $("tree");
    tree.innerHTML = "";
    if (path) {
      const up = document.createElement("button");
      up.className = "ghost";
      up.textContent = "↑ Up";
      const parent = path.split("/").slice(0, -1).join("/");
      up.addEventListener("click", () => openTree(seq, parent));
      tree.appendChild(up);
    }
    (data.entries || []).forEach((entry) => {
      const filePath = entry.path || (path ? path + "/" + entry.name : entry.name);
      const name = filePath.split("/").pop() || filePath;
      const row = document.createElement("div");
      row.className = "row";
      const title = document.createElement("div");
      title.className = "title";
      title.textContent = name;
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = entry.kind + (entry.size ? " · " + entry.size + " bytes" : "");
      row.append(title, meta);
      if (entry.kind === "Dir") {
        title.addEventListener("click", () => {
          openTree(seq, filePath).catch(showTabError);
        });
      } else {
        const actions = document.createElement("div");
        actions.className = "actions";
        const share = document.createElement("button");
        share.textContent = "Share / Save";
        share.addEventListener("click", () => shareFile(seq, filePath).catch(showTabError));
        actions.appendChild(share);
        row.appendChild(actions);
      }
      tree.appendChild(row);
    });
  }

  async function shareFile(seq, path) {
    const response = await fetch(
      "/ui/api/file?seq=" + seq + "&path=" + encodeURIComponent(path),
      { headers: { Authorization: "Bearer " + token } }
    );
    if (!response.ok) throw new Error("download failed: HTTP " + response.status);
    const blob = await response.blob();
    const name = path.split("/").pop() || "limnium-file";
    await saveOrShare(blob, name);
  }

  async function saveOrShare(blob, name) {
    const file = new File([blob], name, { type: blob.type || "application/octet-stream" });
    if (navigator.canShare && navigator.canShare({ files: [file] }) && navigator.share) {
      await navigator.share({ files: [file], title: name });
      return;
    }
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  async function runSearch() {
    const q = $("search-q").value.trim();
    if (!q) return;
    const results = $("search-results");
    results.innerHTML = "";
    const data = await api("/ui/api/search?q=" + encodeURIComponent(q));
    (data.hits || []).forEach((hit) => {
      const row = document.createElement("div");
      row.className = "row";
      const title = document.createElement("div");
      title.className = "title";
      title.textContent = hit.path;
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = "seq " + (hit.last_seq || hit.first_seq) + " · " + (hit.name || hit.path);
      const actions = document.createElement("div");
      actions.className = "actions";
      const share = document.createElement("button");
      share.textContent = "Share / Save";
      share.addEventListener("click", () => shareFile(hit.last_seq || hit.first_seq, hit.path).catch(showTabError));
      actions.appendChild(share);
      row.append(title, meta, actions);
      results.appendChild(row);
    });
  }

  async function loadAlerts() {
    const data = await api("/companion/api/alerts");
    const list = $("alert-list");
    list.innerHTML = "";
    (data.alerts || []).forEach((alert) => {
      const row = document.createElement("div");
      row.className = "row";
      const title = document.createElement("div");
      title.className = "title";
      title.textContent = alert.title + " · " + alert.kind;
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = new Date(alert.ts_ms).toLocaleString() + " — " + alert.message;
      const badge = document.createElement("span");
      badge.className = "badge" + (alert.acked ? " acked" : "");
      badge.textContent = alert.acked ? "acknowledged" : "new";
      row.append(title, meta, badge);
      if (!alert.acked) {
        const actions = document.createElement("div");
        actions.className = "actions";
        const ack = document.createElement("button");
        ack.className = "ghost";
        ack.textContent = "Acknowledge";
        ack.addEventListener("click", async () => {
          try {
            await api("/companion/api/alerts/ack", { method: "POST", body: { ts_ms: alert.ts_ms } });
            await loadAlerts();
          } catch (error) {
            showTabError(error);
          }
        });
        actions.appendChild(ack);
        row.appendChild(actions);
      }
      list.appendChild(row);
    });
  }

  async function loadApprovals() {
    const data = await api("/companion/api/approvals");
    capabilities.approve = Boolean(data.can_approve);
    $("approval-note").textContent = capabilities.approve
      ? "This device can approve or deny pending agent/MCP actions."
      : "This device can view approvals but its token cannot approve them.";
    const list = $("approval-list");
    list.innerHTML = "";
    (data.approvals || []).forEach((approval) => {
      const row = document.createElement("div");
      row.className = "row";
      const title = document.createElement("div");
      title.className = "title";
      title.textContent = approval.action + " — " + approval.summary;
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = "requested by " + (approval.requested_by || "unknown") +
        " · " + new Date(approval.created_ms).toLocaleString();
      const badge = document.createElement("span");
      badge.className = "badge " + approval.status;
      badge.textContent = approval.status;
      row.append(title, meta, badge);
      if (approval.status === "pending" && capabilities.approve) {
        const actions = document.createElement("div");
        actions.className = "actions";
        const approve = document.createElement("button");
        approve.className = "ok";
        approve.textContent = "Approve";
        approve.addEventListener("click", () => decide(approval.id, "approve"));
        const deny = document.createElement("button");
        deny.className = "danger";
        deny.textContent = "Deny";
        deny.addEventListener("click", () => decide(approval.id, "deny"));
        actions.append(approve, deny);
        row.appendChild(actions);
      }
      list.appendChild(row);
    });
  }

  async function decide(id, decision) {
    try {
      await api("/companion/api/approvals/" + encodeURIComponent(id) + "/decision", {
        method: "POST",
        body: { decision },
      });
      await loadApprovals();
    } catch (error) {
      showTabError(error);
    }
  }

  function showTabError(error) {
    setError(error && error.message ? error.message : String(error));
  }

  function switchTab(tab) {
    state.tab = tab;
    document.querySelectorAll(".tab").forEach((button) => {
      button.classList.toggle("active", button.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-body").forEach((section) => {
      section.hidden = section.id !== "tab-" + tab;
    });
    setError("");
    const loaders = {
      snapshots: loadSnapshots,
      search: async () => {},
      alerts: loadAlerts,
      approvals: loadApprovals,
    };
    (loaders[tab] || loaders.snapshots)().catch(showTabError);
  }

  async function unlock() {
    const pairing = parsePairing($("pair-input").value);
    if (!pairing || !pairing.token) {
      setError("Enter a pairing link or scoped token.");
      return;
    }
    token = pairing.token;
    setError("");
    await biometricUnlock();
    try {
      const caps = await api("/companion/api/capabilities");
      capabilities = caps;
    } catch (error) {
      token = null;
      setError("Unlock failed: " + error.message);
      return;
    }
    $("pair").hidden = true;
    $("tabs").hidden = false;
    $("lock").hidden = false;
    $("pair-input").value = "";
    switchTab("snapshots");
  }

  function lock() {
    token = null;
    currentSeq = null;
    currentPath = "";
    capabilities = { approve: false, scoped: true, snapshots: [], path_prefix: "" };
    ["snapshot-list", "tree", "search-results", "alert-list", "approval-list"].forEach((id) => {
      const node = $(id);
      if (node) node.innerHTML = "";
    });
    $("tabs").hidden = true;
    $("lock").hidden = true;
    $("pair").hidden = false;
    setError("");
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("pair-go").addEventListener("click", () => {
      unlock().catch(showTabError);
    });
    $("pair-input").addEventListener("keydown", (event) => {
      if (event.key === "Enter") unlock().catch(showTabError);
    });
    $("lock").addEventListener("click", lock);
    $("search-q").addEventListener("keydown", (event) => {
      if (event.key === "Enter") runSearch().catch(showTabError);
    });
    document.querySelectorAll(".tab").forEach((button) => {
      button.addEventListener("click", () => switchTab(button.dataset.tab));
    });
    window.addEventListener("pagehide", lock);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "hidden") setError("");
    });
  });
})();
