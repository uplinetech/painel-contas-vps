(() => {
  const MODE = window.PANEL_MODE || "user";
  const IS_ADMIN = MODE === "admin";
  let hasPassword = false;
  let accounts = [];
  let currentFilter = "todas";
  let revealedIds = new Set();

  const $ = (id) => document.getElementById(id);

  let toastTimer;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2400);
  }

  function openModal(id) {
    $(id).classList.remove("hidden");
  }

  function closeModal(id) {
    $(id).classList.add("hidden");
  }

  function statusClass(status) {
    const s = (status || "ativa").toLowerCase();
    if (s === "erro de dados" || s === "senha") return "erro-de-dados";
    return s;
  }

  function showConfirm(title, message, confirmText = "Confirmar", isDanger = false) {
    return new Promise((resolve) => {
      const modal = $("confirm-modal");
      const btnOk = $("confirm-ok");
      const btnCancel = $("confirm-cancel");
      const btnClose = $("confirm-close");
      const backdrop = $("confirm-backdrop");

      $("confirm-modal-title").textContent = title;
      $("confirm-modal-message").textContent = message;
      btnOk.textContent = confirmText;
      btnOk.className = isDanger ? "btn btn-danger" : "btn btn-primary";

      const cleanup = (result) => {
        modal.classList.add("hidden");
        btnOk.removeEventListener("click", onOk);
        btnCancel.removeEventListener("click", onCancel);
        btnClose.removeEventListener("click", onCancel);
        backdrop.removeEventListener("click", onCancel);
        resolve(result);
      };

      const onOk = () => cleanup(true);
      const onCancel = () => cleanup(false);

      btnOk.addEventListener("click", onOk);
      btnCancel.addEventListener("click", onCancel);
      btnClose.addEventListener("click", onCancel);
      backdrop.addEventListener("click", onCancel);
      modal.classList.remove("hidden");
      btnOk.focus();
    });
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function api(url, options = {}) {
    const res = await fetch(url, {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && !url.includes("/api/auth/login")) {
      await checkAuth();
      throw new Error(data.error || "Sessão expirada.");
    }
    if (!res.ok) {
      throw new Error(data.error || "Erro na requisição.");
    }
    return data;
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} copiado!`);
    } catch {
      showToast("Não foi possível copiar.");
    }
  }

  function showAuthScreen(exists) {
    hasPassword = exists;
    if (IS_ADMIN) {
      $("auth-title").textContent = exists ? "Acesso Admin" : "Criar Senha de Admin";
      $("auth-subtitle").textContent = exists
        ? "Digite a senha de administrador para gerenciar o painel."
        : "Defina a senha exclusiva do painel de administração.";
    } else {
      $("auth-title").textContent = exists ? "Painel Protegido" : "Criar Senha de Acesso";
      $("auth-subtitle").textContent = exists
        ? "Digite a senha para acessar suas contas."
        : "Defina a senha compartilhada para proteger o painel na VPS.";
    }
    $("auth-submit").textContent = exists ? "Entrar" : "Criar e entrar";
    $("confirm-password-group").classList.toggle("hidden", exists);
    $("confirm-password").required = !exists;
    $("auth-error").classList.add("hidden");
    $("master-password").value = "";
    $("confirm-password").value = "";
    $("auth-screen").classList.remove("hidden");
    $("app-screen").classList.add("hidden");
    setTimeout(() => $("master-password").focus(), 50);
  }

  async function checkAuth() {
    try {
      const status = await api(`/api/auth/status?mode=${MODE}`);
      if (status.authenticated) {
        $("auth-screen").classList.add("hidden");
        $("app-screen").classList.remove("hidden");
        await loadAccounts();
      } else {
        showAuthScreen(status.hasPassword);
      }
    } catch {
      showAuthScreen(true);
    }
  }

  $("toggle-auth-pass").addEventListener("click", () => {
    const input = $("master-password");
    input.type = input.type === "password" ? "text" : "password";
  });

  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pass = $("master-password").value;
    const errorEl = $("auth-error");
    errorEl.classList.add("hidden");

    if (!hasPassword) {
      if (pass !== $("confirm-password").value) {
        errorEl.textContent = "As senhas não coincidem.";
        errorEl.classList.remove("hidden");
        return;
      }
      try {
        await api("/api/auth/setup", {
          method: "POST",
          body: JSON.stringify({ password: pass, mode: MODE }),
        });
        showToast("Senha criada!");
        await checkAuth();
      } catch (err) {
        errorEl.textContent = err.message;
        errorEl.classList.remove("hidden");
      }
      return;
    }

    try {
      await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ password: pass, mode: MODE }),
      });
      await checkAuth();
    } catch (err) {
      errorEl.textContent = err.message;
      errorEl.classList.remove("hidden");
    }
  });

  $("btn-lock").addEventListener("click", async () => {
    await api("/api/auth/logout", {
      method: "POST",
      body: JSON.stringify({ mode: MODE }),
    }).catch(() => {});
    revealedIds.clear();
    accounts = [];
    await checkAuth();
  });

  $("btn-change-pass")?.addEventListener("click", () => {
    $("new-master-password").value = "";
    $("confirm-new-master-password").value = "";
    $("pass-error").classList.add("hidden");
    openModal("pass-modal");
  });

  $("pass-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const p1 = $("new-master-password").value;
    const p2 = $("confirm-new-master-password").value;
    if (p1 !== p2) {
      $("pass-error").textContent = "As senhas não coincidem.";
      $("pass-error").classList.remove("hidden");
      return;
    }
    try {
      await api("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ password: p1 }),
      });
      closeModal("pass-modal");
      showToast("Senha atualizada!");
    } catch (err) {
      $("pass-error").textContent = err.message;
      $("pass-error").classList.remove("hidden");
    }
  });

  document.querySelectorAll("[data-close-modal]").forEach((el) => {
    el.addEventListener("click", () => closeModal(el.dataset.closeModal));
  });

  async function loadAccounts() {
    const q = $("search-input").value.trim();
    const params = new URLSearchParams({ status: currentFilter, q });
    const data = await api(`/api/accounts?${params.toString()}`);
    accounts = data.accounts || [];
    const counts = data.counts || {};
    $("count-todas").textContent = counts.todas || 0;
    $("count-ativa").textContent = counts.ativa || 0;
    $("count-desativada").textContent = counts.desativada || 0;
    $("count-reposicao").textContent = counts["reposição"] || 0;
    $("count-erro-dados").textContent = counts["erro de dados"] || 0;

    document.querySelectorAll(".stat-card").forEach((card) => {
      card.classList.toggle("active", card.dataset.statusFilter === currentFilter);
    });
    $("status-filter").value = currentFilter;
    renderTable();
  }

  const ICONS = {
    copy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`,
    eye: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`,
    eyeOff: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>`,
    line: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="m17 2 4 4-4 4"/><path d="M3 11v-1a4 4 0 0 1 4-4h14"/><path d="m7 22-4-4 4-4"/><path d="M21 13v1a4 4 0 0 1-4 4H3"/></svg>`,
    note: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h5"/></svg>`,
    cookie: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a10 10 0 1 0 10 10 4 4 0 0 1-5-5 4 4 0 0 1-5-5"/><path d="M8.5 8.5v.01"/><path d="M16 15.5v.01"/><path d="M12 12v.01"/><path d="M11 17v.01"/><path d="M7 14v.01"/></svg>`,
    edit: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/><path d="m15 5 4 4"/></svg>`,
    trash: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>`,
  };

  function renderTable() {
    const tbody = $("accounts-tbody");
    if (accounts.length === 0) {
      tbody.innerHTML = "";
      $("empty-state").classList.remove("hidden");
      return;
    }
    $("empty-state").classList.add("hidden");

    tbody.innerHTML = accounts
      .map((acc) => {
        const revealed = revealedIds.has(acc.id);
        const status = acc.status || "ativa";
        const maskedPass = revealed
          ? acc.password
          : "•".repeat(Math.min(Math.max((acc.password || "").length, 6), 12));
        const masked2fa = acc.twofa ? (revealed ? acc.twofa : "••••••") : "—";

        return `
          <tr data-id="${escapeHtml(acc.id)}">
            <td>
              <span class="id-badge">#${escapeHtml(acc.id)}</span>
            </td>
            <td>
              <div class="inline-group">
                <span title="${escapeHtml(acc.login)}">${escapeHtml(acc.login)}</span>
                <button type="button" class="icon-btn" data-action="copy-login" title="Copiar login" aria-label="Copiar login">${ICONS.copy}</button>
              </div>
            </td>
            <td class="cell-secret">
              <div class="inline-group">
                <span>${escapeHtml(maskedPass)}</span>
                <button type="button" class="icon-btn" data-action="copy-pass" title="Copiar senha" aria-label="Copiar senha">${ICONS.copy}</button>
              </div>
            </td>
            <td class="cell-secret">
              <div class="inline-group">
                <span>${escapeHtml(masked2fa)}</span>
                ${
                  acc.twofa
                    ? `<button type="button" class="icon-btn" data-action="copy-2fa" title="Copiar chave 2FA" aria-label="Copiar chave 2FA">${ICONS.copy}</button>`
                    : ""
                }
                ${
                  acc.otp
                    ? `<button type="button" class="otp-badge" data-action="copy-otp" title="Copiar código OTP (${escapeHtml(acc.otp)})">
                        <span>${escapeHtml(acc.otp)}</span>
                        <span class="otp-timer" data-otp-timer="${escapeHtml(acc.id)}">${escapeHtml(acc.otpRemaining || 30)}s</span>
                      </button>`
                    : ""
                }
              </div>
            </td>
            <td>
              <select class="status-select ${escapeHtml(statusClass(status))}" data-action="change-status" aria-label="Status">
                <option value="ativa" ${status === "ativa" ? "selected" : ""}>Ativa</option>
                <option value="desativada" ${status === "desativada" ? "selected" : ""}>Desativada</option>
                <option value="reposição" ${status === "reposição" ? "selected" : ""}>Reposição</option>
                <option value="erro de dados" ${status === "erro de dados" || status === "senha" ? "selected" : ""}>Erro de dados</option>
              </select>
            </td>
            <td class="muted" title="${escapeHtml([acc.note ? `Usuário: ${acc.note}` : "", acc.adminNote ? `Admin: ${acc.adminNote}` : ""].filter(Boolean).join(" | "))}">
              ${escapeHtml(acc.adminNote || acc.note || "—")}
            </td>
            <td>
              <div class="actions-cell">
                <button type="button" class="icon-btn" data-action="toggle-reveal" title="${revealed ? "Ocultar" : "Mostrar"}" aria-label="${revealed ? "Ocultar" : "Mostrar"}">
                  ${revealed ? ICONS.eyeOff : ICONS.eye}
                </button>
                <button type="button" class="icon-btn" data-action="copy-line" title="Copiar login;senha;2fa" aria-label="Copiar linha completa">${ICONS.line}</button>
                <button type="button" class="icon-btn" data-action="note" title="Notas" aria-label="Notas">${ICONS.note}</button>
                ${
                  acc.hasFile
                    ? `<button type="button" class="icon-btn cookie-btn" data-action="download-file" title="Baixar arquivo: ${escapeHtml(acc.fileName || "cookie")}" aria-label="Baixar arquivo">${ICONS.cookie}</button>`
                    : ""
                }
                ${
                  IS_ADMIN
                    ? `<button type="button" class="icon-btn" data-action="edit" title="Editar" aria-label="Editar">${ICONS.edit}</button>
                       <button type="button" class="icon-btn danger" data-action="delete" title="Excluir" aria-label="Excluir">${ICONS.trash}</button>`
                    : ""
                }
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  let searchTimer;
  $("search-input").addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => loadAccounts().catch((e) => showToast(e.message)), 180);
  });

  $("status-filter").addEventListener("change", (e) => {
    currentFilter = e.target.value;
    loadAccounts().catch((err) => showToast(err.message));
  });

  document.querySelectorAll(".stat-card").forEach((card) => {
    card.addEventListener("click", () => {
      currentFilter = card.dataset.statusFilter;
      loadAccounts().catch((err) => showToast(err.message));
    });
  });

  $("accounts-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const id = Number(btn.closest("tr")?.dataset.id);
    const acc = accounts.find((a) => a.id === id);
    if (!acc) return;

    const action = btn.dataset.action;
    if (action === "toggle-reveal") {
      if (revealedIds.has(id)) revealedIds.delete(id);
      else revealedIds.add(id);
      renderTable();
    } else if (action === "copy-login") {
      copyText(acc.login, "Login");
    } else if (action === "copy-pass") {
      copyText(acc.password, "Senha");
    } else if (action === "copy-2fa") {
      copyText(acc.twofa, "2FA");
    } else if (action === "copy-otp") {
      copyText(acc.otp, "Código OTP");
    } else if (action === "copy-line") {
      copyText(`${acc.login};${acc.password};${acc.twofa || ""}`, "login;senha;2fa");
    } else if (action === "note") {
      $("note-account-id").value = acc.id;
      $("note-modal-title").textContent = `Notas — #${acc.id} ${acc.login}`;
      $("note-user-textarea").value = acc.note || "";
      $("note-admin-textarea").value = acc.adminNote || "";
      openModal("note-modal");
      setTimeout(() => $(IS_ADMIN ? "note-admin-textarea" : "note-user-textarea").focus(), 50);
    } else if (action === "download-file") {
      window.location.href = `/api/accounts/${acc.id}/file`;
      showToast(`Baixando ${acc.fileName || "arquivo"}...`);
    } else if (action === "edit") {
      openAccountModal(acc);
    } else if (action === "delete") {
      const ok = await showConfirm(
        "Excluir conta",
        `Tem certeza que deseja excluir a conta #${acc.id} (${acc.login})? Esta ação não pode ser desfeita.`,
        "Excluir",
        true
      );
      if (ok) {
        try {
          await api(`/api/accounts/${id}`, { method: "DELETE" });
          showToast("Conta excluída.");
          await loadAccounts();
        } catch (err) {
          showToast(err.message);
        }
      }
    }
  });

  $("accounts-tbody").addEventListener("change", async (e) => {
    const select = e.target.closest("select[data-action='change-status']");
    if (!select) return;
    const id = Number(select.closest("tr")?.dataset.id);
    try {
      await api(`/api/accounts/${id}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status: select.value }),
      });
      showToast("Status atualizado.");
      await loadAccounts();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("note-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = Number($("note-account-id").value);
    try {
      if (IS_ADMIN) {
        const adminNote = $("note-admin-textarea").value.trim();
        await api(`/api/accounts/${id}/admin-note`, {
          method: "PATCH",
          body: JSON.stringify({ adminNote }),
        });
        showToast("Nota do Admin salva!");
      } else {
        const note = $("note-user-textarea").value.trim();
        await api(`/api/accounts/${id}/user-note`, {
          method: "PATCH",
          body: JSON.stringify({ note }),
        });
        showToast("Nota do Usuário salva!");
      }
      closeModal("note-modal");
      await loadAccounts();
    } catch (err) {
      showToast(err.message);
    }
  });

  function openAccountModal(acc = null) {
    $("account-modal-title").textContent = acc ? "Editar conta" : "Nova conta";
    $("account-id").value = acc ? acc.id : "";
    $("quick-paste").value = "";
    $("acc-login").value = acc ? acc.login : "";
    $("acc-password").value = acc ? acc.password : "";
    $("acc-2fa").value = acc ? acc.twofa || "" : "";
    $("acc-status").value = acc ? acc.status : "ativa";
    $("acc-note").value = acc ? acc.note || "" : "";
    $("acc-file").value = "";

    const currentBox = $("acc-file-current");
    if (acc && acc.hasFile) {
      $("acc-file-name").textContent = acc.fileName || "Arquivo anexado";
      $("acc-file-download").href = `/api/accounts/${acc.id}/file`;
      currentBox.classList.remove("hidden");
    } else {
      currentBox.classList.add("hidden");
    }

    openModal("account-modal");
    setTimeout(() => $("quick-paste").focus(), 50);
  }

  $("acc-file-remove")?.addEventListener("click", async () => {
    const id = $("account-id").value;
    if (!id) return;
    const ok = await showConfirm(
      "Remover arquivo",
      "Deseja remover o arquivo anexado desta conta?",
      "Remover",
      true
    );
    if (!ok) return;
    try {
      await api(`/api/accounts/${id}/file`, { method: "DELETE" });
      $("acc-file-current").classList.add("hidden");
      showToast("Arquivo removido!");
      await loadAccounts();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("btn-add")?.addEventListener("click", () => openAccountModal());

  $("quick-paste").addEventListener("input", (e) => {
    const val = e.target.value.trim();
    if (!val.includes(";")) return;
    const [login = "", password = "", twofa = ""] = val.split(";").map((s) => s.trim());
    if (login) $("acc-login").value = login;
    if (password) $("acc-password").value = password;
    if (twofa !== undefined) $("acc-2fa").value = twofa;
  });

  $("account-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("account-id").value;
    const payload = {
      login: $("acc-login").value.trim(),
      password: $("acc-password").value.trim(),
      twofa: $("acc-2fa").value.trim(),
      status: $("acc-status").value,
      note: $("acc-note").value.trim(),
    };
    const fileInput = $("acc-file");
    const selectedFile = fileInput?.files?.[0] || null;

    try {
      let savedAccount;
      if (id) {
        savedAccount = await api(`/api/accounts/${id}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
      } else {
        savedAccount = await api("/api/accounts", {
          method: "POST",
          body: JSON.stringify(payload),
        });
      }

      if (selectedFile && savedAccount?.id) {
        const fd = new FormData();
        fd.append("file", selectedFile);
        const res = await fetch(`/api/accounts/${savedAccount.id}/file`, {
          method: "POST",
          credentials: "same-origin",
          body: fd,
        });
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.error || "Erro ao enviar arquivo.");
        }
      }

      showToast(id ? "Conta atualizada!" : "Conta adicionada!");
      closeModal("account-modal");
      await loadAccounts();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("btn-bulk-files")?.addEventListener("click", () => {
    $("bulk-files-input").value = "";
    $("bulk-files-result").classList.add("hidden");
    $("bulk-files-result").innerHTML = "";
    openModal("bulk-files-modal");
  });

  $("bulk-files-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const files = $("bulk-files-input").files;
    if (!files || files.length === 0) return;

    const btn = $("bulk-files-submit");
    const resultEl = $("bulk-files-result");
    btn.disabled = true;
    btn.textContent = "Enviando...";

    try {
      const fd = new FormData();
      for (const f of files) fd.append("files", f);

      const res = await fetch("/api/accounts/files/bulk", {
        method: "POST",
        credentials: "same-origin",
        body: fd,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Erro ao enviar arquivos.");

      const matched = data.matched || [];
      const unmatched = data.unmatched || [];

      let html = `<div style="color: var(--ativa);"><strong>${matched.length}</strong> arquivo(s) vinculado(s).</div>`;
      if (unmatched.length > 0) {
        html += `<div style="color: var(--reposicao); margin-top: 6px;"><strong>${unmatched.length}</strong> sem conta correspondente: ${escapeHtml(unmatched.join(", "))}</div>`;
      }
      resultEl.innerHTML = html;
      resultEl.classList.remove("hidden");

      showToast(`${matched.length} arquivo(s) vinculado(s)!`);
      await loadAccounts();
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Enviar e vincular";
    }
  });

  $("btn-bulk-add")?.addEventListener("click", () => {
    $("bulk-textarea").value = "";
    openModal("bulk-modal");
  });

  $("bulk-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const data = await api("/api/accounts/bulk", {
        method: "POST",
        body: JSON.stringify({
          status: $("bulk-status").value,
          text: $("bulk-textarea").value,
        }),
      });
      closeModal("bulk-modal");
      showToast(`${data.added} conta(s) importada(s)!`);
      await loadAccounts();
    } catch (err) {
      showToast(err.message);
    }
  });

  function buildExportUrl(fmt) {
    const q = $("search-input").value.trim();
    const params = new URLSearchParams({ status: currentFilter, q });
    return `/api/backup/export/${fmt}?${params.toString()}`;
  }

  // Botão direto de baixar .txt
  $("btn-download-txt-direct").addEventListener("click", () => {
    window.location.href = buildExportUrl("txt");
    showToast("Baixando TXT...");
  });

  // Backup dropdown (apenas admin)
  const backupDropdown = $("backup-dropdown");
  const btnBackupMenu = $("btn-backup-menu");
  if (btnBackupMenu && backupDropdown) {
    btnBackupMenu.addEventListener("click", (e) => {
      e.stopPropagation();
      backupDropdown.classList.toggle("hidden");
    });
    document.addEventListener("click", () => backupDropdown.classList.add("hidden"));

    backupDropdown.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-export]");
      if (!btn) return;
      const fmt = btn.dataset.export;
      window.location.href = buildExportUrl(fmt);
      showToast(`Baixando backup ${fmt.toUpperCase()}...`);
    });
  }

  // Restaurar backup JSON (apenas admin)
  $("btn-import-backup")?.addEventListener("click", () => {
    $("file-import-backup").click();
  });

  $("file-import-backup")?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const ok = await showConfirm(
        "Restaurar backup",
        "Deseja importar as contas deste arquivo JSON para o servidor? Elas serão adicionadas às contas atuais.",
        "Importar"
      );
      if (ok) {
        const res = await api("/api/backup/import", {
          method: "POST",
          body: JSON.stringify(parsed),
        });
        showToast(`${res.added} conta(s) importada(s)!`);
        await loadAccounts();
      }
    } catch (err) {
      showToast(err.message || "Arquivo de backup inválido.");
    } finally {
      e.target.value = "";
    }
  });

  // Atualiza contador regressivo do OTP e renova códigos ao virar os 30s
  setInterval(() => {
    if ($("app-screen").classList.contains("hidden")) return;
    if (!accounts.some((a) => a.otp)) return;
    const remaining = 30 - (Math.floor(Date.now() / 1000) % 30);
    document.querySelectorAll("[data-otp-timer]").forEach((el) => {
      el.textContent = `${remaining}s`;
    });
    if (remaining === 30) {
      loadAccounts().catch(() => {});
    }
  }, 1000);

  checkAuth();
})();
