/* SmartStego Cloud Frontend Application */
(() => {
  "use strict";

  const state = {
    user: null,
    smtpConfigured: false,
    socket: null,
    activeView: "chats",
    chatFilter: "private", // 'private' | 'group'
    conversations: [],
    activeConvId: null,
    activeConv: null,
    messages: [],
    sharingMode: "confidential",
    pendingUploadFile: null,
    selectedInspectFileId: null,
    otpTargetFileId: null,
    otpTargetFilename: "",
    locationConsent: "denied",
    gpsCoords: null,
    viewerFileId: null,
    securityFilter: "all",
    searchTimer: null,
  };

  // ---------- Helpers ----------
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(msg, type = "info") {
    const box = $("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 4500);
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let val = Number(bytes);
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function formatTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString([], {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function fileStatus(file) {
    if (!file) return "active";
    if (file.is_revoked) return "revoked";
    const now = Date.now();
    if (file.expires_at && now > new Date(file.expires_at).getTime()) return "expired";
    if (file.available_from && now < new Date(file.available_from).getTime()) return "scheduled";
    return "active";
  }

  async function api(url, options = {}) {
    const opts = { credentials: "same-origin", ...options };
    if (opts.body && !(opts.body instanceof FormData) && typeof opts.body === "object") {
      opts.headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, opts);
    const contentType = res.headers.get("Content-Type") || "";
    const data = contentType.includes("application/json") ? await res.json() : null;
    if (!res.ok) {
      const err = new Error((data && data.error) || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function openModal(id) {
    $(id).classList.remove("hidden");
  }

  function closeModal(id) {
    $(id).classList.add("hidden");
  }

  // ---------- Auth Switching & Handlers ----------
  function switchAuthTab(tabName) {
    document.querySelectorAll(".auth-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.authTab === tabName);
    });
    document.querySelectorAll(".auth-form").forEach((f) => f.classList.remove("active"));
    $(`form-${tabName}`).classList.add("active");
  }

  function showAuthScreen() {
    $("auth-screen").classList.remove("hidden");
    $("app-shell").classList.add("hidden");
    if (state.socket) {
      state.socket.disconnect();
      state.socket = null;
    }
  }

  function showAppShell() {
    $("auth-screen").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    renderCurrentUser();
    connectSocket();
    loadConversations();
    loadContactsDirectory("");
    loadStegoHistory();
    loadSecurityOverview();
  }

  function renderCurrentUser() {
    const u = state.user;
    if (!u) return;
    $("my-display-name").textContent = u.display_name;
    $("my-username").textContent = `@${u.username}`;
    $("my-uid").textContent = u.unique_uid;
    $("my-avatar").textContent = (u.display_name || u.username || "U")[0].toUpperCase();
    $("my-avatar").style.background = u.avatar_color || "#0f766e";

    $("set-uid").value = u.unique_uid;
    $("set-email").value = u.email || "";
    $("set-display-name").value = u.display_name || "";
    $("set-bio").value = u.bio || "";
    $("set-color").value = u.avatar_color || "#0f766e";
    $("smtp-status-note").textContent = state.smtpConfigured
      ? "SMTP Email Delivery: Configured via environment variables."
      : "SMTP Email Delivery: Not configured yet. Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD in .env to deliver real OTP emails.";
  }

  // ---------- Socket.IO ----------
  function connectSocket() {
    if (typeof io === "undefined") {
      $("socket-live-pill").textContent = "Socket Library Unavailable";
      return;
    }
    if (state.socket) state.socket.disconnect();
    state.socket = io({ withCredentials: true });

    state.socket.on("connect", () => {
      $("socket-live-pill").textContent = "Live Socket Connected";
      if (state.activeConvId) {
        state.socket.emit("join_conversation", { conversation_id: state.activeConvId });
      }
    });

    state.socket.on("disconnect", () => {
      $("socket-live-pill").textContent = "Reconnecting...";
    });

    state.socket.on("new_message", (msg) => {
      if (msg.conversation_id === state.activeConvId) {
        if (!state.messages.some((m) => m.id === msg.id)) {
          state.messages.push(msg);
          renderMessages();
        }
      } else {
        toast(`New ${msg.sharing_mode} message from @${msg.sender_username}`, "info");
      }
      loadConversations();
    });

    state.socket.on("conversation_updated", () => {
      loadConversations();
    });

    state.socket.on("group_updated", () => {
      loadConversations();
      if (state.activeConv && state.activeConv.type === "group") {
        openConversation(state.activeConv.id);
      }
    });

    state.socket.on("messages_read", ({ conversation_id }) => {
      if (conversation_id === state.activeConvId) {
        state.messages.forEach((m) => {
          if (m.sender_id === state.user.id) m.is_read = true;
        });
        renderMessages();
      }
    });

    state.socket.on("user_status", ({ user_id, is_online }) => {
      state.conversations.forEach((c) => {
        if (c.peer && c.peer.id === user_id) c.peer.is_online = is_online;
      });
      renderSidebarList();
      if (state.activeConv && state.activeConv.peer && state.activeConv.peer.id === user_id) {
        $("chat-peer-status").textContent = is_online ? "Online" : "Offline";
      }
    });

    state.socket.on("file_policy_updated", (evt) => {
      state.messages.forEach((m) => {
        if (m.file && m.file.id === evt.file_id) {
          if ("is_revoked" in evt) m.file.is_revoked = evt.is_revoked;
          if ("expires_at" in evt) m.file.expires_at = evt.expires_at;
          if ("available_from" in evt) m.file.available_from = evt.available_from;
        }
      });
      renderMessages();
      if (state.selectedInspectFileId === evt.file_id) {
        inspectFileSecurity(evt.file_id);
      }
      if (state.activeView === "security") loadSecurityOverview();
    });

    state.socket.on("file_access_event", (ev) => {
      toast(
        `Monitor: @${ev.recipient_username} (${ev.event_type}) on ${ev.original_filename}`,
        ev.access_status === "denied" ? "error" : "info"
      );
      if (state.selectedInspectFileId === ev.file_id) {
        inspectFileSecurity(ev.file_id);
      }
      loadSecurityOverview();
    });

    state.socket.on("security_alert", (alert) => {
      toast(`Security Alert: ${alert.title}`, "error");
      loadSecurityOverview();
      if (state.selectedInspectFileId && alert.file_id === state.selectedInspectFileId) {
        inspectFileSecurity(state.selectedInspectFileId);
      }
    });
  }

  // ---------- Views & Navigation ----------
  function switchView(viewName, chatFilter = null) {
    state.activeView = viewName;
    if (chatFilter) state.chatFilter = chatFilter;

    document.querySelectorAll(".nav-item").forEach((btn) => {
      const matchView = btn.dataset.view === viewName;
      const matchFilter = !btn.dataset.chatFilter || btn.dataset.chatFilter === state.chatFilter;
      btn.classList.toggle("active", matchView && (viewName !== "chats" || matchFilter));
    });

    document.querySelectorAll(".workspace-view").forEach((v) => v.classList.remove("active"));
    $(`view-${viewName}`).classList.add("active");

    const mainWs = document.querySelector(".main-workspace");
    mainWs.classList.toggle("chat-focused", viewName === "chats");

    if (viewName === "chats") {
      renderSidebarList();
    } else if (viewName === "contacts") {
      loadContactsDirectory($("contacts-search-input").value.trim());
    } else if (viewName === "stego") {
      loadStegoHistory();
    } else if (viewName === "security") {
      loadSecurityOverview();
    }
  }

  // ---------- Conversations & Sidebar ----------
  async function loadConversations() {
    try {
      const data = await api("/api/conversations");
      state.conversations = data.conversations || [];
      if (state.activeConvId) {
        state.activeConv = state.conversations.find((c) => c.id === state.activeConvId) || state.activeConv;
      }
      renderSidebarList();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function renderSidebarList() {
    const container = $("sidebar-list");
    const searchVal = $("sidebar-search-input").value.trim();

    if (searchVal.length > 0) {
      try {
        const res = await api(`/api/users/search?q=${encodeURIComponent(searchVal)}`);
        const users = res.users || [];
        if (!users.length) {
          container.innerHTML = `<div class="muted-text" style="padding:12px;color:#94a3b8;">No verified users match "${escapeHtml(searchVal)}".</div>`;
          return;
        }
        container.innerHTML = users
          .map(
            (u) => `
          <div class="conv-item" data-start-user="${u.id}">
            <div class="avatar" style="background:${escapeHtml(u.avatar_color)}">${escapeHtml((u.display_name || u.username)[0].toUpperCase())}</div>
            <div class="conv-body">
              <div class="conv-top">
                <span class="conv-name">${escapeHtml(u.display_name)}</span>
                ${u.is_online ? '<span class="online-dot" title="Online"></span>' : ""}
              </div>
              <div class="conv-preview">@${escapeHtml(u.username)} • ${escapeHtml(u.unique_uid)}</div>
            </div>
          </div>`
          )
          .join("");
        container.querySelectorAll("[data-start-user]").forEach((el) => {
          el.addEventListener("click", () => startPrivateChat(Number(el.dataset.startUser)));
        });
      } catch (err) {
        container.innerHTML = `<div class="muted-text" style="padding:12px;">${escapeHtml(err.message)}</div>`;
      }
      return;
    }

    const filtered = state.conversations.filter((c) => c.type === state.chatFilter);
    if (!filtered.length) {
      container.innerHTML = `<div style="padding:14px;color:#94a3b8;font-size:0.84rem;">No ${
        state.chatFilter === "group" ? "group" : "private"
      } chats yet. Search a user above or create a group!</div>`;
      return;
    }

    container.innerHTML = filtered
      .map((c) => {
        const isGroup = c.type === "group";
        const title = isGroup ? c.group?.name || "Group" : c.peer?.display_name || "User";
        const sub = isGroup
          ? `${c.group?.member_count || 0} members`
          : `@${c.peer?.username || ""} • ${c.peer?.unique_uid || ""}`;
        const lastText = c.last_message ? c.last_message.content : sub;
        const avatarHtml =
          isGroup && c.group?.avatar_url
            ? `<img src="${escapeHtml(c.group.avatar_url)}" alt="" />`
            : escapeHtml(title[0].toUpperCase());
        const bg = isGroup ? "#0369a1" : c.peer?.avatar_color || "#0f766e";
        const activeCls = c.id === state.activeConvId ? "active" : "";

        return `
        <div class="conv-item ${activeCls}" data-conv-id="${c.id}">
          <div class="avatar" style="background:${escapeHtml(bg)}">${avatarHtml}</div>
          <div class="conv-body">
            <div class="conv-top">
              <span class="conv-name">${escapeHtml(title)}</span>
              <span class="conv-time">${c.last_message ? formatTime(c.last_message.created_at) : ""}</span>
            </div>
            <div class="conv-top">
              <span class="conv-preview">${
                c.last_message?.sharing_mode === "confidential" ? "🔒 " : ""
              }${escapeHtml(lastText)}</span>
              ${c.unread_count > 0 ? `<span class="conv-unread">${c.unread_count}</span>` : ""}
            </div>
          </div>
        </div>`;
      })
      .join("");

    container.querySelectorAll("[data-conv-id]").forEach((el) => {
      el.addEventListener("click", () => openConversation(Number(el.dataset.convId)));
    });
  }

  async function startPrivateChat(recipientId) {
    try {
      const res = await api("/api/conversations/private", {
        method: "POST",
        body: { recipient_id: recipientId },
      });
      $("sidebar-search-input").value = "";
      state.chatFilter = "private";
      switchView("chats", "private");
      await loadConversations();
      await openConversation(res.conversation_id);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function openConversation(convId) {
    state.activeConvId = convId;
    state.activeConv = state.conversations.find((c) => c.id === convId) || null;
    if (state.socket) state.socket.emit("join_conversation", { conversation_id: convId });

    switchView("chats", state.activeConv ? state.activeConv.type : state.chatFilter);
    $("app-shell").classList.add("mobile-chat-open");
    $("chat-empty-state").classList.add("hidden");
    $("chat-active-area").classList.remove("hidden");

    if (state.activeConv) {
      const isGroup = state.activeConv.type === "group";
      const title = isGroup ? state.activeConv.group?.name : state.activeConv.peer?.display_name;
      $("chat-peer-name").textContent = title || "Conversation";
      $("chat-peer-uid").textContent = isGroup
        ? `${state.activeConv.group?.member_count || 0} members`
        : state.activeConv.peer?.unique_uid || "";
      $("chat-peer-status").textContent = isGroup
        ? state.activeConv.group?.description || "Encrypted Group Workspace"
        : state.activeConv.peer?.is_online
        ? "Online"
        : state.activeConv.peer?.last_seen
        ? `Last seen ${formatTime(state.activeConv.peer.last_seen)}`
        : "Offline";

      const av = $("chat-peer-avatar");
      if (isGroup && state.activeConv.group?.avatar_url) {
        av.innerHTML = `<img src="${escapeHtml(state.activeConv.group.avatar_url)}" alt="" />`;
      } else {
        av.textContent = (title || "C")[0].toUpperCase();
        av.style.background = isGroup ? "#0369a1" : state.activeConv.peer?.avatar_color || "#0f766e";
      }
      $("btn-group-info").classList.toggle("hidden", !isGroup);
    }

    try {
      const data = await api(`/api/conversations/${convId}/messages`);
      state.messages = data.messages || [];
      renderMessages();
      loadConversations();
      const latestFileMsg = [...state.messages].reverse().find((m) => m.file);
      if (latestFileMsg) inspectFileSecurity(latestFileMsg.file.id);
    } catch (err) {
      toast(err.message, "error");
    }
    renderSidebarList();
  }

  function renderMessages() {
    const list = $("message-list");
    if (!state.messages.length) {
      list.innerHTML = `<div class="msg-row system"><div class="msg-system-pill">No messages yet. Confidential Sharing (AES-256-GCM) is active by default.</div></div>`;
      return;
    }

    list.innerHTML = state.messages
      .map((m) => {
        if (m.message_type === "system") {
          return `<div class="msg-row system"><div class="msg-system-pill">${escapeHtml(m.content)}</div></div>`;
        }
        const mine = m.sender_id === state.user.id;
        const rowCls = mine ? "mine" : "theirs";
        const isConf = m.sharing_mode === "confidential";
        const ticks = mine ? (m.is_read ? "✓✓ Read" : "✓ Delivered") : "";

        let fileHtml = "";
        if (m.file) {
          const f = m.file;
          const st = fileStatus(f);
          fileHtml = `
            <div class="file-card">
              <div class="file-card-top">
                <div>
                  <div class="file-card-name">${escapeHtml(f.original_filename)}</div>
                  <div class="file-card-sub">${formatBytes(f.file_size)} • <code>${escapeHtml(f.file_ref)}</code></div>
                </div>
                <span class="status-pill ${st}">${st}</span>
              </div>
              <div class="file-card-badges">
                ${f.is_encrypted ? '<span class="status-pill info">AES-256-GCM</span>' : ""}
                ${f.requires_otp ? '<span class="status-pill pending">Email OTP</span>' : ""}
                ${f.watermark_enabled ? '<span class="status-pill info">Dynamic Watermark</span>' : ""}
                ${!f.allow_forwarding ? '<span class="status-pill denied">No Forward</span>' : ""}
                ${f.expires_at ? `<span class="status-pill pending">Exp: ${formatTime(f.expires_at)}</span>` : ""}
              </div>
              <div class="file-card-actions">
                <button class="btn btn-sm btn-primary" data-open-file="${f.id}" data-file-name="${escapeHtml(f.original_filename)}" data-req-otp="${f.requires_otp}" data-is-sender="${f.sender_id === state.user.id}">Open / View</button>
                <button class="btn btn-sm btn-secondary" data-inspect-file="${f.id}">Inspect Security</button>
                ${
                  f.sender_id === state.user.id && !f.is_revoked
                    ? `<button class="btn btn-sm btn-danger" data-revoke-file="${f.id}">Revoke</button>`
                    : ""
                }
              </div>
            </div>`;
        }

        const forwardAction = m.allow_forwarding
          ? `<button class="link-btn" style="font-size:0.72rem;" data-forward-msg="${m.id}">Forward</button>`
          : `<span title="Forwarding disabled for confidential content">No Forward</span>`;

        return `
          <div class="msg-row ${rowCls}">
            <div class="msg-bubble">
              ${!mine ? `<div class="msg-sender">@${escapeHtml(m.sender_username)} (${escapeHtml(m.sender_uid)})</div>` : ""}
              <div class="msg-text">${escapeHtml(m.content)}</div>
              ${fileHtml}
              <div class="msg-meta">
                ${isConf ? '<span class="conf-tag">Confidential</span>' : "<span>Normal</span>"}
                <span>${forwardAction}</span>
                <span>${formatTime(m.created_at)}</span>
                ${ticks ? `<span>${ticks}</span>` : ""}
              </div>
            </div>
          </div>`;
      })
      .join("");

    list.querySelectorAll("[data-open-file]").forEach((btn) => {
      btn.addEventListener("click", () =>
        handleOpenFile(
          Number(btn.dataset.openFile),
          btn.dataset.fileName,
          btn.dataset.reqOtp === "true",
          btn.dataset.isSender === "true"
        )
      );
    });
    list.querySelectorAll("[data-inspect-file]").forEach((btn) => {
      btn.addEventListener("click", () => inspectFileSecurity(Number(btn.dataset.inspectFile)));
    });
    list.querySelectorAll("[data-revoke-file]").forEach((btn) => {
      btn.addEventListener("click", () => revokeFile(Number(btn.dataset.revokeFile)));
    });
    list.querySelectorAll("[data-forward-msg]").forEach((btn) => {
      btn.addEventListener("click", () => promptForwardMessage(Number(btn.dataset.forwardMsg)));
    });

    list.scrollTop = list.scrollHeight;
  }

  function updateSharingModeUI() {
    const isConf = $("toggle-confidential-mode").checked;
    state.sharingMode = isConf ? "confidential" : "normal";
    const badge = $("mode-label-badge");
    const banner = $("sharing-mode-banner");
    badge.className = `mode-badge ${state.sharingMode}`;
    badge.textContent = isConf ? "Confidential Mode" : "Normal Mode";
    banner.className = `sharing-mode-banner ${state.sharingMode}`;
    $("sharing-mode-text").innerHTML = isConf
      ? "<strong>Confidential Sharing Active (Default):</strong> AES-256-GCM encryption, recipient-only access, email OTP unlock, dynamic watermark, expiry/revocation &amp; anti-forwarding enforced."
      : "<strong>Normal Sharing Active:</strong> Standard authenticated in-app messaging and file sharing (forwarding enabled, no OTP or watermark).";
    $("message-input").placeholder = isConf
      ? "Write an encrypted confidential message..."
      : "Write a normal message...";
  }

  async function promptForwardMessage(msgId) {
    const choices = state.conversations
      .filter((c) => c.id !== state.activeConvId)
      .map((c) => `${c.id}: ${c.type === "group" ? c.group?.name : c.peer?.display_name}`);
    if (!choices.length) {
      toast("No other conversation available to forward to.", "error");
      return;
    }
    const input = window.prompt(`Enter destination conversation ID to forward:\n${choices.join("\n")}`);
    if (!input) return;
    const targetId = Number(input.trim());
    try {
      await api(`/api/messages/${msgId}/forward`, {
        method: "POST",
        body: { target_conversation_id: targetId },
      });
      toast("Message forwarded.", "success");
      loadConversations();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // ---------- File Sharing, OTP Unlock, Consent & Protected Viewer ----------
  function openShareFileModal(file) {
    state.pendingUploadFile = file;
    $("share-file-summary").innerHTML = `
      <strong>Selected File:</strong> ${escapeHtml(file.name)} (${formatBytes(file.size)})<br/>
      <span class="muted-text">Files are stored encrypted outside public web directories and validated on every backend request.</span>
    `;
    $("share-mode-select").value = state.sharingMode;
    $("confidential-policy-fields").classList.toggle("hidden", state.sharingMode !== "confidential");
    $("share-available-from").value = "";
    $("share-expires-at").value = "";
    $("share-caption").value = "";
    openModal("modal-share-file");
  }

  async function handleOpenFile(fileId, filename, requiresOtp, isSender) {
    inspectFileSecurity(fileId);
    if (!requiresOtp || isSender) {
      await launchProtectedViewer(fileId, filename);
      return;
    }

    // Try direct access first in case OTP session is still valid; otherwise trigger OTP + Consent screen
    try {
      const probe = await fetch(`/api/files/${fileId}/access?mode=preview`, { credentials: "same-origin" });
      if (probe.ok) {
        const blob = await probe.blob();
        const wmRef = probe.headers.get("X-Watermark-Ref") || "";
        showViewerFromBlob(fileId, filename, blob, probe.headers.get("Content-Type") || "", wmRef);
        return;
      }
      const errData = await probe.json().catch(() => ({}));
      if (errData.reason !== "otp_required") {
        toast(errData.error || "Access denied.", "error");
        return;
      }
    } catch (err) {
      toast(err.message, "error");
      return;
    }

    // Need Email OTP verification
    state.otpTargetFileId = fileId;
    state.otpTargetFilename = filename;
    state.locationConsent = "denied";
    state.gpsCoords = null;
    $("otp-file-label").textContent = `Protected File: ${filename}. An email OTP is required to verify your identity.`;
    $("consent-status-text").textContent = "Status: Not yet chosen (defaults to Location Unavailable)";
    $("unlock-otp-input").value = "";
    $("otp-dev-notice").classList.add("hidden");
    openModal("modal-otp-unlock");
    await requestFileOtp(fileId);
  }

  async function requestFileOtp(fileId) {
    try {
      const res = await api(`/api/files/${fileId}/request-otp`, { method: "POST" });
      toast(res.email_sent ? "OTP sent to your registered email." : res.email_detail, res.email_sent ? "success" : "info");
      if (res.dev_fallback && res.dev_otp) {
        $("otp-dev-notice").textContent = `Dev OTP Fallback (SMTP unconfigured): ${res.dev_otp}`;
        $("otp-dev-notice").classList.remove("hidden");
      }
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function launchProtectedViewer(fileId, filename) {
    try {
      const res = await fetch(`/api/files/${fileId}/access?mode=preview`, { credentials: "same-origin" });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        toast(err.error || "Unable to open file.", "error");
        return;
      }
      const blob = await res.blob();
      const wmRef = res.headers.get("X-Watermark-Ref") || "";
      const mime = res.headers.get("Content-Type") || "";
      showViewerFromBlob(fileId, filename, blob, mime, wmRef);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function showViewerFromBlob(fileId, filename, blob, mime, wmRef) {
    state.viewerFileId = fileId;
    const objUrl = URL.createObjectURL(blob);
    $("viewer-filename").textContent = filename;
    $("viewer-wm-badge").textContent = wmRef
      ? `Dynamic Watermark Applied • Ref: ${wmRef} • Recipient: @${state.user.username} (${state.user.unique_uid})`
      : "Protected Authenticated Session";
    const dl = $("viewer-download-btn");
    dl.href = `/api/files/${fileId}/access?mode=download`;
    dl.setAttribute("download", filename);

    const content = $("viewer-content");
    if (mime.includes("pdf")) {
      content.innerHTML = `<iframe src="${objUrl}"></iframe>`;
    } else if (mime.startsWith("image/")) {
      content.innerHTML = `<img src="${objUrl}" alt="${escapeHtml(filename)}" />`;
    } else if (mime.startsWith("audio/")) {
      content.innerHTML = `<audio controls src="${objUrl}" style="width:100%"></audio>`;
    } else if (mime.startsWith("video/")) {
      content.innerHTML = `<video controls src="${objUrl}"></video>`;
    } else if (mime.startsWith("text/")) {
      blob.text().then((txt) => {
        content.innerHTML = `<pre>${escapeHtml(txt)}</pre>`;
      });
    } else {
      content.innerHTML = `<div style="text-align:center;padding:24px;">
        <p><strong>${escapeHtml(filename)}</strong> (${escapeHtml(mime)})</p>
        <p class="muted-text" style="margin:8px 0 14px;">Inline browser preview is unavailable for this document format. Use Download above.</p>
      </div>`;
    }
    openModal("modal-file-viewer");
    if (state.selectedInspectFileId === fileId) inspectFileSecurity(fileId);
  }

  async function revokeFile(fileId) {
    if (!window.confirm("Revoke access immediately? Receivers will be blocked even with existing links.")) return;
    try {
      const res = await api(`/api/files/${fileId}/revoke`, { method: "POST" });
      toast(res.message, "success");
      if (state.activeConvId) openConversation(state.activeConvId);
      if (state.selectedInspectFileId === fileId) inspectFileSecurity(fileId);
      loadSecurityOverview();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // ---------- Right Security Panel Inspector ----------
  async function inspectFileSecurity(fileId) {
    state.selectedInspectFileId = fileId;
    $("app-shell").classList.remove("right-collapsed");
    const body = $("right-panel-body");
    body.innerHTML = `<div class="muted-text">Loading security telemetry...</div>`;
    try {
      const data = await api(`/api/files/${fileId}/details`);
      const f = data.file;
      const logsHtml = (data.logs || [])
        .slice(0, 12)
        .map((l) => {
          const loc =
            l.location_consent === "granted" && l.gps_lat !== null
              ? `<a target="_blank" rel="noopener" href="https://www.openstreetmap.org/?mlat=${l.gps_lat}&mlon=${l.gps_lng}#map=15/${l.gps_lat}/${l.gps_lng}">GPS (${l.gps_lat}, ${l.gps_lng})</a>`
              : "Location Unavailable";
          return `
            <div style="border-bottom:1px solid #e2e8f0;padding:6px 0;font-size:0.78rem;">
              <div style="display:flex;justify-content:space-between;">
                <strong>@${escapeHtml(l.recipient_username)}</strong>
                <span class="status-pill ${l.access_status}">${escapeHtml(l.event_type)}</span>
              </div>
              <div class="muted-text">${formatTime(l.created_at)} • Opens: ${l.open_count} • ${loc}</div>
              ${l.watermark_ref ? `<div class="muted-text">WM: <code>${escapeHtml(l.watermark_ref)}</code></div>` : ""}
            </div>`;
        })
        .join("");

      body.innerHTML = `
        <div class="inspector-block">
          <h4>File &amp; Encryption</h4>
          <div class="kv-row"><span>Filename</span><strong>${escapeHtml(f.original_filename)}</strong></div>
          <div class="kv-row"><span>File Ref</span><strong><code>${escapeHtml(f.file_ref)}</code></strong></div>
          <div class="kv-row"><span>Mode</span><strong>${escapeHtml(f.sharing_mode.toUpperCase())}</strong></div>
          <div class="kv-row"><span>Encryption</span><strong>${escapeHtml(f.encryption_alg)}</strong></div>
          <div class="kv-row"><span>Status</span><span class="status-pill ${f.status}">${escapeHtml(f.status)}</span></div>
          <div class="kv-row"><span>Anti-Forward</span><strong>${f.allow_forwarding ? "Allowed" : "Enforced (Disabled)"}</strong></div>
        </div>

        <div class="inspector-block">
          <h4>Policy &amp; Expiry</h4>
          <div class="kv-row"><span>Email OTP</span><strong>${f.requires_otp ? "Required" : "Off"}</strong></div>
          <div class="kv-row"><span>Watermark</span><strong>${f.watermark_enabled ? "Dynamic Recipient Stamp" : "Off"}</strong></div>
          <div class="kv-row"><span>Available From</span><strong>${f.available_from ? formatTime(f.available_from) : "Immediate"}</strong></div>
          <div class="kv-row"><span>Expires At</span><strong>${f.expires_at ? formatTime(f.expires_at) : "Never"}</strong></div>
          ${
            f.is_sender
              ? `<div class="btn-row mt-16">
                  <button class="btn btn-sm btn-secondary" id="insp-edit-policy">Edit Expiry/Schedule</button>
                  ${
                    !f.is_revoked
                      ? `<button class="btn btn-sm btn-danger" id="insp-revoke">Revoke Now</button>`
                      : ""
                  }
                </div>`
              : ""
          }
        </div>

        <div class="inspector-block">
          <h4>Receivers (${(data.receivers || []).length})</h4>
          ${(data.receivers || [])
            .map(
              (r) => `
            <div class="kv-row">
              <span>@${escapeHtml(r.username)} (${escapeHtml(r.unique_uid)})</span>
              <strong>${r.otp_verified_until ? "OTP Active" : "Locked"}</strong>
            </div>`
            )
            .join("") || '<div class="muted-text">No external receivers.</div>'}
        </div>

        <div class="inspector-block">
          <h4>Watermark Records (${(data.watermarks || []).length})</h4>
          ${(data.watermarks || [])
            .slice(0, 5)
            .map(
              (w) => `
            <div style="font-size:0.76rem;padding:4px 0;border-bottom:1px solid #e2e8f0;">
              <code>${escapeHtml(w.watermark_ref)}</code> → @${escapeHtml(w.recipient_username)} (${formatTime(w.created_at)})
            </div>`
            )
            .join("") || '<div class="muted-text">Generated dynamically when recipient opens PDF/Image.</div>'}
        </div>

        <div class="inspector-block">
          <h4>Access History</h4>
          ${logsHtml || '<div class="muted-text">No access events recorded yet.</div>'}
        </div>
      `;

      const editBtn = $("insp-edit-policy");
      if (editBtn) {
        editBtn.addEventListener("click", () => openPolicyEditModal(f));
      }
      const revBtn = $("insp-revoke");
      if (revBtn) {
        revBtn.addEventListener("click", () => revokeFile(f.id));
      }
    } catch (err) {
      body.innerHTML = `<div class="muted-text">${escapeHtml(err.message)}</div>`;
    }
  }

  function openPolicyEditModal(file) {
    $("policy-file-id").value = file.id;
    $("policy-available-from").value = file.available_from ? file.available_from.slice(0, 16) : "";
    $("policy-expires-at").value = file.expires_at ? file.expires_at.slice(0, 16) : "";
    openModal("modal-policy-edit");
  }

  // ---------- Contacts Directory ----------
  async function loadContactsDirectory(query = "") {
    try {
      const res = await api(`/api/users/search?q=${encodeURIComponent(query)}`);
      const users = res.users || [];
      const grid = $("contacts-grid");
      if (!users.length) {
        grid.innerHTML = `<div class="card muted-text">No registered verified users found.</div>`;
        return;
      }
      grid.innerHTML = users
        .map(
          (u) => `
        <div class="contact-card">
          <div class="contact-card-head">
            <div class="avatar" style="background:${escapeHtml(u.avatar_color)}">${escapeHtml((u.display_name || u.username)[0].toUpperCase())}</div>
            <div>
              <strong>${escapeHtml(u.display_name)}</strong>
              <div class="muted-text">@${escapeHtml(u.username)} • <code>${escapeHtml(u.unique_uid)}</code></div>
            </div>
          </div>
          <div class="muted-text">${escapeHtml(u.bio || "Using SmartStego Cloud")}</div>
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span class="status-pill ${u.is_online ? "active" : "info"}">${u.is_online ? "Online" : "Offline"}</span>
            <button class="btn btn-sm btn-primary" data-chat-user="${u.id}">Start Private Chat</button>
          </div>
        </div>`
        )
        .join("");

      grid.querySelectorAll("[data-chat-user]").forEach((b) => {
        b.addEventListener("click", () => startPrivateChat(Number(b.dataset.chatUser)));
      });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // ---------- Group Creation & Management ----------
  async function openCreateGroupModal() {
    $("group-modal-title").textContent = "Create New Group";
    const res = await api("/api/users/search?q=");
    const users = res.users || [];
    $("group-modal-body").innerHTML = `
      <form id="form-create-group">
        <div class="field">
          <label for="grp-name">Group Name</label>
          <input id="grp-name" type="text" required minlength="2" placeholder="Engineering Research Team" />
        </div>
        <div class="field">
          <label for="grp-desc">Description</label>
          <input id="grp-desc" type="text" placeholder="Confidential project file sharing" />
        </div>
        <div class="field">
          <label for="grp-avatar">Group Profile Image (Optional)</label>
          <input id="grp-avatar" type="file" accept=".png,.jpg,.jpeg,.webp" />
        </div>
        <div class="field">
          <label>Select Verified Members</label>
          <div style="max-height:160px;overflow-y:auto;border:1px solid var(--border);border-radius:8px;padding:8px;">
            ${
              users.length
                ? users
                    .map(
                      (u) => `
              <label style="display:flex;align-items:center;gap:8px;padding:4px 0;font-size:0.86rem;">
                <input type="checkbox" name="grp_member" value="${u.id}" />
                <span>${escapeHtml(u.display_name)} (@${escapeHtml(u.username)} • ${escapeHtml(u.unique_uid)})</span>
              </label>`
                    )
                    .join("")
                : '<div class="muted-text">No other verified users found yet.</div>'
            }
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary modal-close" data-close="modal-group">Cancel</button>
          <button type="submit" class="btn btn-primary">Create Group</button>
        </div>
      </form>`;
    openModal("modal-group");

    $("form-create-group").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData();
      fd.append("name", $("grp-name").value.trim());
      fd.append("description", $("grp-desc").value.trim());
      const checked = Array.from(document.querySelectorAll('input[name="grp_member"]:checked')).map((c) => c.value);
      fd.append("member_ids", checked.join(","));
      const av = $("grp-avatar").files[0];
      if (av) fd.append("avatar", av);

      try {
        const created = await api("/api/groups", { method: "POST", body: fd });
        closeModal("modal-group");
        toast("Group created!", "success");
        state.chatFilter = "group";
        await loadConversations();
        await openConversation(created.conversation_id);
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  async function openManageGroupModal() {
    if (!state.activeConv || !state.activeConv.group) return;
    const groupId = state.activeConv.group.id;
    try {
      const [grpData, searchData] = await Promise.all([
        api(`/api/groups/${groupId}/members`),
        api("/api/users/search?q="),
      ]);
      const isAdmin = grpData.group.my_role === "admin";
      const memberIds = new Set(grpData.members.map((m) => m.id));
      const candidates = (searchData.users || []).filter((u) => !memberIds.has(u.id));

      $("group-modal-title").textContent = `Group: ${grpData.group.name}`;
      $("group-modal-body").innerHTML = `
        ${
          isAdmin
            ? `<form id="form-add-grp-member" class="inline-input" style="margin-bottom:14px;">
                <select id="add-member-select" style="flex:1;padding:8px;border:1px solid var(--border);border-radius:8px;">
                  ${
                    candidates.length
                      ? candidates
                          .map((u) => `<option value="${u.id}">${escapeHtml(u.display_name)} (@${escapeHtml(u.username)})</option>`)
                          .join("")
                      : '<option value="">No available users to add</option>'
                  }
                </select>
                <button type="submit" class="btn btn-sm btn-primary" ${candidates.length ? "" : "disabled"}>Add Member</button>
              </form>`
            : ""
        }
        <div style="display:flex;flex-direction:column;gap:8px;">
          ${grpData.members
            .map(
              (m) => `
            <div style="display:flex;justify-content:space-between;align-items:center;padding:8px;border:1px solid var(--border);border-radius:8px;">
              <div>
                <strong>${escapeHtml(m.display_name)}</strong>
                <div class="muted-text">@${escapeHtml(m.username)} • ${escapeHtml(m.unique_uid)} • <span class="status-pill ${m.role === "admin" ? "active" : "info"}">${escapeHtml(m.role)}</span></div>
              </div>
              ${
                (isAdmin && m.id !== state.user.id) || m.id === state.user.id
                  ? `<button class="btn btn-sm btn-danger" data-rem-member="${m.id}">${m.id === state.user.id ? "Leave" : "Remove"}</button>`
                  : ""
              }
            </div>`
            )
            .join("")}
        </div>
      `;
      openModal("modal-group");

      const addForm = $("form-add-grp-member");
      if (addForm) {
        addForm.addEventListener("submit", async (e) => {
          e.preventDefault();
          const uid = Number($("add-member-select").value);
          if (!uid) return;
          try {
            await api(`/api/groups/${groupId}/members`, { method: "POST", body: { user_id: uid } });
            toast("Member added.", "success");
            openManageGroupModal();
            openConversation(state.activeConvId);
          } catch (err) {
            toast(err.message, "error");
          }
        });
      }

      $("group-modal-body")
        .querySelectorAll("[data-rem-member]")
        .forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              await api(`/api/groups/${groupId}/members/${btn.dataset.remMember}`, { method: "DELETE" });
              toast("Group membership updated.", "success");
              closeModal("modal-group");
              loadConversations();
            } catch (err) {
              toast(err.message, "error");
            }
          });
        });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // ---------- Steganography Studio ----------
  async function loadStegoHistory() {
    try {
      const data = await api("/api/stego/history");
      const tbody = $("stego-history-body");
      const rows = data.history || [];
      if (!rows.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="muted-text">No steganography operations yet.</td></tr>`;
        return;
      }
      tbody.innerHTML = rows
        .map(
          (r) => `
        <tr>
          <td>${formatTime(r.created_at)}</td>
          <td><span class="status-pill info">${escapeHtml(r.operation)}</span></td>
          <td>${escapeHtml(r.cover_filename || r.stego_filename || "-")}</td>
          <td>${escapeHtml(r.payload_type)}${r.attached_filename ? ` (${escapeHtml(r.attached_filename)})` : ""}</td>
          <td>${formatBytes(r.payload_bytes)} / ${formatBytes(r.capacity_bytes)}</td>
          <td><span class="status-pill ${r.status}">${escapeHtml(r.status)}</span>${
            r.error_message ? `<div class="muted-text">${escapeHtml(r.error_message)}</div>` : ""
          }</td>
          <td>${
            r.download_url
              ? `<a class="btn btn-sm btn-teal" href="${escapeHtml(r.download_url)}">Download PNG</a>`
              : "-"
          }</td>
        </tr>`
        )
        .join("");
    } catch (err) {
      // Ignore if unauthenticated
    }
  }

  // ---------- Security Centre ----------
  async function loadSecurityOverview() {
    try {
      const [ov, filesRes] = await Promise.all([
        api("/api/security/overview"),
        api(`/api/security/files?filter=${encodeURIComponent(state.securityFilter)}`),
      ]);

      const m = ov.metrics || {};
      $("kpi-total-shared").textContent = m.total_shared ?? 0;
      $("kpi-encrypted").textContent = m.encrypted_files ?? 0;
      $("kpi-success").textContent = m.successful_accesses ?? 0;
      $("kpi-failed").textContent = m.failed_attempts ?? 0;
      $("kpi-expired").textContent = m.expired_files ?? 0;
      $("kpi-revoked").textContent = m.revoked_files ?? 0;

      const unresolvedCount = (ov.alerts || []).filter((a) => !a.is_resolved).length;
      const badge = $("alert-badge");
      badge.textContent = unresolvedCount;
      badge.classList.toggle("hidden", unresolvedCount === 0);

      drawSecurityChart(ov.activity_series || []);
      renderAlertsFeed(ov.alerts || []);
      renderMonitoredFiles(filesRes.files || []);
      renderAccessLogs(ov.recent_logs || []);
    } catch (err) {
      // Quietly handle if user just logged out
    }
  }

  function drawSecurityChart(series) {
    const canvas = $("security-chart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    if (!series.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "13px Segoe UI, sans-serif";
      ctx.fillText("No file access activity recorded in the last 7 days yet.", 24, h / 2);
      return;
    }

    const maxVal = Math.max(1, ...series.map((s) => Math.max(s.granted_cnt, s.denied_cnt)));
    const padL = 36;
    const padB = 28;
    const chartW = w - padL - 16;
    const chartH = h - padB - 20;
    const groupW = chartW / series.length;
    const barW = Math.min(22, groupW * 0.34);

    ctx.strokeStyle = "#e2e8f0";
    ctx.beginPath();
    ctx.moveTo(padL, 12);
    ctx.lineTo(padL, 12 + chartH);
    ctx.lineTo(w - 12, 12 + chartH);
    ctx.stroke();

    series.forEach((s, i) => {
      const gx = padL + i * groupW + groupW / 2;
      const gH = (s.granted_cnt / maxVal) * (chartH - 10);
      const dH = (s.denied_cnt / maxVal) * (chartH - 10);

      ctx.fillStyle = "#0d9488";
      ctx.fillRect(gx - barW - 2, 12 + chartH - gH, barW, gH);

      ctx.fillStyle = "#dc2626";
      ctx.fillRect(gx + 2, 12 + chartH - dH, barW, dH);

      ctx.fillStyle = "#475569";
      ctx.font = "11px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(s.day.slice(5), gx, h - 8);
    });
  }

  function renderAlertsFeed(alerts) {
    const feed = $("security-alerts-feed");
    if (!alerts.length) {
      feed.innerHTML = `<div class="muted-text">No security alerts triggered.</div>`;
      return;
    }
    feed.innerHTML = alerts
      .map(
        (a) => `
      <div class="alert-item ${escapeHtml(a.severity)}">
        <div style="display:flex;justify-content:space-between;gap:8px;">
          <strong>${escapeHtml(a.title)}</strong>
          <span class="muted-text">${formatTime(a.created_at)}</span>
        </div>
        <div style="margin:3px 0;">${escapeHtml(a.message)}</div>
        ${
          !a.is_resolved
            ? `<button class="btn btn-sm btn-secondary" data-resolve-alert="${a.id}">Resolve</button>`
            : `<span class="status-pill granted">Resolved</span>`
        }
      </div>`
      )
      .join("");
    feed.querySelectorAll("[data-resolve-alert]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await api(`/api/security/alerts/${btn.dataset.resolveAlert}/resolve`, { method: "POST" });
        loadSecurityOverview();
      });
    });
  }

  function renderMonitoredFiles(files) {
    const tbody = $("sec-files-body");
    if (!files.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted-text">No shared files match this filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = files
      .map(
        (f) => `
      <tr>
        <td><strong>${escapeHtml(f.original_filename)}</strong><div class="muted-text"><code>${escapeHtml(f.file_ref)}</code></div></td>
        <td>${escapeHtml(f.sharing_mode)}</td>
        <td><span class="status-pill ${f.status}">${escapeHtml(f.status)}</span></td>
        <td>${f.open_events}</td>
        <td>${f.denied_events}</td>
        <td>${f.expires_at ? formatTime(f.expires_at) : "None"}</td>
        <td>
          <div class="btn-row">
            <button class="btn btn-sm btn-secondary" data-sec-inspect="${f.id}">Inspect</button>
            ${
              !f.is_revoked
                ? `<button class="btn btn-sm btn-danger" data-sec-revoke="${f.id}">Revoke</button>`
                : ""
            }
          </div>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-sec-inspect]").forEach((b) =>
      b.addEventListener("click", () => inspectFileSecurity(Number(b.dataset.secInspect)))
    );
    tbody.querySelectorAll("[data-sec-revoke]").forEach((b) =>
      b.addEventListener("click", () => revokeFile(Number(b.dataset.secRevoke)))
    );
  }

  function renderAccessLogs(logs) {
    const tbody = $("sec-logs-body");
    if (!logs.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted-text">No access events recorded yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = logs
      .map((l) => {
        const gpsHtml =
          l.location_consent === "granted" && l.gps_lat !== null
            ? `<div><strong>GPS:</strong> ${l.gps_lat}, ${l.gps_lng} (<a target="_blank" rel="noopener" href="https://www.openstreetmap.org/?mlat=${l.gps_lat}&mlon=${l.gps_lng}#map=15/${l.gps_lat}/${l.gps_lng}">View Map</a>)</div>`
            : `<div><strong>GPS:</strong> Location Unavailable (${escapeHtml(l.location_consent)})</div>`;
        const ipNote = `<div class="muted-text">${escapeHtml(l.approx_ip_location || "")}</div>`;

        return `
        <tr>
          <td>${formatTime(l.created_at)}</td>
          <td>@${escapeHtml(l.recipient_username)}<div class="muted-text"><code>${escapeHtml(l.recipient_uid)}</code></div></td>
          <td>${escapeHtml(l.original_filename)}<div class="muted-text"><code>${escapeHtml(l.file_ref)}</code></div></td>
          <td><span class="status-pill ${l.access_status}">${escapeHtml(l.event_type)} (${escapeHtml(l.access_status)})</span></td>
          <td>Opens: ${l.open_count}${l.session_start ? `<div class="muted-text">Start: ${formatTime(l.session_start)}</div>` : ""}${
          l.session_end ? `<div class="muted-text">End: ${formatTime(l.session_end)}</div>` : ""
        }</td>
          <td>${l.watermark_ref ? `<code>${escapeHtml(l.watermark_ref)}</code>` : "-"}</td>
          <td>${gpsHtml}${ipNote}</td>
        </tr>`;
      })
      .join("");
  }

  // ---------- Event Wiring ----------
  function bindEvents() {
    // Auth Tabs & Switch Links
    document.querySelectorAll(".auth-tab").forEach((b) =>
      b.addEventListener("click", () => switchAuthTab(b.dataset.authTab))
    );
    document.querySelectorAll("[data-switch-auth]").forEach((b) =>
      b.addEventListener("click", () => switchAuthTab(b.dataset.switchAuth))
    );

    // Login
    $("form-login").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: {
            identifier: $("login-identifier").value.trim(),
            password: $("login-password").value,
          },
        });
        state.user = res.user;
        toast("Signed in!", "success");
        showAppShell();
      } catch (err) {
        if (err.data?.needs_verification) {
          $("verify-email").value = err.data.email || "";
          switchAuthTab("verify");
        }
        toast(err.message, "error");
      }
    });

    // Register
    $("form-register").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/register", {
          method: "POST",
          body: {
            username: $("reg-username").value.trim(),
            display_name: $("reg-display").value.trim(),
            email: $("reg-email").value.trim(),
            password: $("reg-password").value,
          },
        });
        $("verify-email").value = res.email;
        const notice = $("verify-dev-notice");
        if (res.dev_fallback && res.dev_otp) {
          notice.textContent = `Dev OTP Fallback (SMTP unconfigured): ${res.dev_otp}`;
          notice.classList.remove("hidden");
        } else {
          notice.classList.add("hidden");
        }
        toast(res.email_sent ? "Account created! Check your email for OTP." : res.email_detail, "info");
        switchAuthTab("verify");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Verify Email
    $("form-verify").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/verify-email", {
          method: "POST",
          body: {
            email: $("verify-email").value.trim(),
            otp: $("verify-otp").value.trim(),
          },
        });
        state.user = res.user;
        toast("Email verified!", "success");
        showAppShell();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btn-resend-verify").addEventListener("click", async () => {
      const email = $("verify-email").value.trim();
      if (!email) return toast("Enter your email first.", "error");
      try {
        const res = await api("/api/auth/resend-verification", { method: "POST", body: { email } });
        if (res.dev_fallback && res.dev_otp) {
          $("verify-dev-notice").textContent = `Dev OTP Fallback: ${res.dev_otp}`;
          $("verify-dev-notice").classList.remove("hidden");
        }
        toast(res.message, "info");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Reset Password
    $("btn-send-reset-otp").addEventListener("click", async () => {
      const email = $("reset-email").value.trim();
      if (!email) return toast("Enter your account email.", "error");
      try {
        const res = await api("/api/auth/forgot-password", { method: "POST", body: { email } });
        if (res.dev_fallback && res.dev_otp) {
          $("reset-dev-notice").textContent = `Dev Reset OTP Fallback: ${res.dev_otp}`;
          $("reset-dev-notice").classList.remove("hidden");
        }
        toast(res.message, "info");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("form-reset").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/reset-password", {
          method: "POST",
          body: {
            email: $("reset-email").value.trim(),
            otp: $("reset-otp").value.trim(),
            new_password: $("reset-new-password").value,
          },
        });
        toast(res.message, "success");
        switchAuthTab("login");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Logout & Navigation
    $("btn-logout").addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" }).catch(() => {});
      state.user = null;
      showAuthScreen();
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view, btn.dataset.chatFilter || null));
    });

    $("sidebar-search-input").addEventListener("input", () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(renderSidebarList, 200);
    });

    $("btn-new-group").addEventListener("click", openCreateGroupModal);
    $("btn-group-info").addEventListener("click", openManageGroupModal);
    $("btn-mobile-back").addEventListener("click", () => $("app-shell").classList.remove("mobile-chat-open"));
    $("btn-toggle-right-panel").addEventListener("click", () =>
      $("app-shell").classList.toggle("right-collapsed")
    );
    $("btn-close-right-panel").addEventListener("click", () =>
      $("app-shell").classList.add("right-collapsed")
    );

    $("toggle-confidential-mode").addEventListener("change", updateSharingModeUI);

    // Send Message
    $("form-send-message").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.activeConvId) return;
      const input = $("message-input");
      const content = input.value.trim();
      if (!content) return;
      try {
        const res = await api(`/api/conversations/${state.activeConvId}/messages`, {
          method: "POST",
          body: { content, sharing_mode: state.sharingMode },
        });
        input.value = "";
        if (!state.messages.some((m) => m.id === res.message.id)) {
          state.messages.push(res.message);
          renderMessages();
        }
        loadConversations();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Attachment Popover & Share Policy Modal
    $("btn-attach-toggle").addEventListener("click", () => {
      $("attach-popover").classList.toggle("hidden");
    });
    document.querySelectorAll(".attach-option").forEach((opt) => {
      opt.addEventListener("click", () => {
        $("attach-popover").classList.add("hidden");
        const fi = $("hidden-file-input");
        fi.accept = opt.dataset.accept;
        fi.value = "";
        fi.click();
      });
    });
    $("hidden-file-input").addEventListener("change", (e) => {
      const f = e.target.files[0];
      if (f) openShareFileModal(f);
    });
    $("share-mode-select").addEventListener("change", (e) => {
      $("confidential-policy-fields").classList.toggle("hidden", e.target.value !== "confidential");
    });

    $("form-share-file").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.pendingUploadFile || !state.activeConvId) return;
      const fd = new FormData();
      fd.append("conversation_id", state.activeConvId);
      fd.append("file", state.pendingUploadFile);
      fd.append("sharing_mode", $("share-mode-select").value);
      fd.append("available_from", $("share-available-from").value);
      fd.append("expires_at", $("share-expires-at").value);
      fd.append("requires_otp", $("share-req-otp").checked ? "true" : "false");
      fd.append("watermark_enabled", $("share-watermark").checked ? "true" : "false");
      fd.append("caption", $("share-caption").value.trim());

      try {
        const res = await api("/api/files/share", { method: "POST", body: fd });
        closeModal("modal-share-file");
        toast("File encrypted & shared!", "success");
        if (!state.messages.some((m) => m.id === res.message.id)) {
          state.messages.push(res.message);
          renderMessages();
        }
        inspectFileSecurity(res.file_id);
        loadConversations();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Location Consent + OTP Unlock
    $("btn-consent-allow").addEventListener("click", () => {
      if (!navigator.geolocation) {
        state.locationConsent = "denied";
        $("consent-status-text").textContent = "Browser Geolocation unsupported — Location Unavailable.";
        return;
      }
      $("consent-status-text").textContent = "Requesting browser location permission...";
      navigator.geolocation.getCurrentPosition(
        (pos) => {
          state.locationConsent = "granted";
          state.gpsCoords = {
            lat: pos.coords.latitude,
            lng: pos.coords.longitude,
            acc: pos.coords.accuracy,
          };
          $("consent-status-text").textContent = `Permission Granted: GPS (${pos.coords.latitude.toFixed(5)}, ${pos.coords.longitude.toFixed(5)})`;
        },
        () => {
          state.locationConsent = "denied";
          state.gpsCoords = null;
          $("consent-status-text").textContent = "Permission Denied — Location Unavailable will be recorded.";
        },
        { enableHighAccuracy: true, timeout: 8000 }
      );
    });

    $("btn-consent-deny").addEventListener("click", () => {
      state.locationConsent = "denied";
      state.gpsCoords = null;
      $("consent-status-text").textContent = "Declined by user — Location Unavailable will be recorded.";
    });

    $("btn-resend-file-otp").addEventListener("click", () => {
      if (state.otpTargetFileId) requestFileOtp(state.otpTargetFileId);
    });

    $("form-unlock-otp").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.otpTargetFileId) return;
      try {
        await api(`/api/files/${state.otpTargetFileId}/verify-otp`, {
          method: "POST",
          body: {
            otp: $("unlock-otp-input").value.trim(),
            location_consent: state.locationConsent,
            gps_lat: state.gpsCoords?.lat ?? null,
            gps_lng: state.gpsCoords?.lng ?? null,
            gps_accuracy: state.gpsCoords?.acc ?? null,
          },
        });
        closeModal("modal-otp-unlock");
        toast("OTP verified! Opening watermarked file...", "success");
        await launchProtectedViewer(state.otpTargetFileId, state.otpTargetFilename);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Close File Viewer & record session_end
    $("btn-close-viewer").addEventListener("click", async () => {
      const fid = state.viewerFileId;
      closeModal("modal-file-viewer");
      $("viewer-content").innerHTML = "";
      if (fid) {
        await api(`/api/files/${fid}/session-end`, { method: "POST" }).catch(() => {});
        if (state.selectedInspectFileId === fid) inspectFileSecurity(fid);
      }
      state.viewerFileId = null;
    });

    // Edit Policy Modal
    $("form-policy-edit").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fid = Number($("policy-file-id").value);
      try {
        await api(`/api/files/${fid}/policy`, {
          method: "PATCH",
          body: {
            available_from: $("policy-available-from").value,
            expires_at: $("policy-expires-at").value,
          },
        });
        closeModal("modal-policy-edit");
        toast("File policy updated.", "success");
        inspectFileSecurity(fid);
        loadSecurityOverview();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Modal Close Buttons
    document.addEventListener("click", (e) => {
      if (e.target.matches(".modal-close")) {
        closeModal(e.target.dataset.close);
      }
    });

    // Contacts Search
    $("btn-contacts-search").addEventListener("click", () =>
      loadContactsDirectory($("contacts-search-input").value.trim())
    );
    $("contacts-search-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") loadContactsDirectory($("contacts-search-input").value.trim());
    });

    // Steganography Studio
    $("stego-cover-file").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const fd = new FormData();
      fd.append("cover_image", file);
      try {
        const info = await api("/api/stego/capacity", { method: "POST", body: fd });
        $("stego-capacity-info").textContent = `Valid ${info.format} cover (${info.width}×${info.height}) • Max encrypted payload capacity: ${formatBytes(info.capacity_bytes)} (${info.capacity_bytes.toLocaleString()} bytes).`;
      } catch (err) {
        $("stego-capacity-info").textContent = err.message;
        toast(err.message, "error");
      }
    });

    $("form-stego-hide").addEventListener("submit", async (e) => {
      e.preventDefault();
      const cover = $("stego-cover-file").files[0];
      if (!cover) return;
      const fd = new FormData();
      fd.append("cover_image", cover);
      fd.append("secret_text", $("stego-secret-text").value);
      fd.append("password", $("stego-hide-password").value);
      const att = $("stego-attach-file").files[0];
      if (att) fd.append("attachment", att);

      const box = $("stego-hide-result");
      try {
        const res = await api("/api/stego/hide", { method: "POST", body: fd });
        box.innerHTML = `
          <strong>Success!</strong> ${escapeHtml(res.message)}<br/>
          Dimensions: ${res.width}×${res.height} • Payload: ${formatBytes(res.payload_bytes)} / ${formatBytes(res.capacity_bytes)}
          <div class="mt-16">
            <a class="btn btn-sm btn-teal" href="${escapeHtml(res.download_url)}">Download Stego PNG</a>
          </div>`;
        box.classList.remove("hidden");
        toast("Stego image generated!", "success");
        loadStegoHistory();
      } catch (err) {
        box.classList.add("hidden");
        toast(err.message, "error");
        loadStegoHistory();
      }
    });

    $("form-stego-extract").addEventListener("submit", async (e) => {
      e.preventDefault();
      const stegoFile = $("stego-extract-file").files[0];
      if (!stegoFile) return;
      const fd = new FormData();
      fd.append("stego_image", stegoFile);
      fd.append("password", $("stego-extract-password").value);

      const box = $("stego-extract-result");
      try {
        const res = await api("/api/stego/extract", { method: "POST", body: fd });
        box.innerHTML = `
          <strong>Payload Decrypted!</strong>
          ${res.secret_text ? `<pre>${escapeHtml(res.secret_text)}</pre>` : '<div class="muted-text">No text payload (file only).</div>'}
          ${
            res.attached_download_url
              ? `<div class="mt-16"><a class="btn btn-sm btn-primary" href="${escapeHtml(res.attached_download_url)}">Download Recovered File: ${escapeHtml(res.attached_filename)}</a></div>`
              : ""
          }`;
        box.classList.remove("hidden");
        toast("Secret extracted!", "success");
        loadStegoHistory();
      } catch (err) {
        box.classList.add("hidden");
        toast(err.message, "error");
        loadStegoHistory();
      }
    });

    $("btn-refresh-stego-history").addEventListener("click", loadStegoHistory);

    // Security Centre Filters & Refresh
    $("btn-refresh-security").addEventListener("click", loadSecurityOverview);
    $("sec-file-filters").querySelectorAll(".filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        $("sec-file-filters").querySelectorAll(".filter-pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.securityFilter = pill.dataset.filter;
        loadSecurityOverview();
      });
    });

    // Profile Settings
    $("form-settings").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/profile", {
          method: "PUT",
          body: {
            display_name: $("set-display-name").value.trim(),
            bio: $("set-bio").value.trim(),
            avatar_color: $("set-color").value,
          },
        });
        state.user = res.user;
        renderCurrentUser();
        toast("Profile saved.", "success");
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  // ---------- Bootstrap ----------
  async function init() {
    bindEvents();
    updateSharingModeUI();
    try {
      const me = await api("/api/auth/me");
      state.smtpConfigured = Boolean(me.smtp_configured);
      if (me.authenticated && me.user?.is_verified) {
        state.user = me.user;
        showAppShell();
      } else {
        showAuthScreen();
      }
    } catch {
      showAuthScreen();
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
