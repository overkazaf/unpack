/**
 * UNPACK Studio — XSS-Safe UI Components, Clipboard Helpers & Micro-Visualizations
 */
(function (global) {
  "use strict";

  const ESC_MAP = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
    "`": "&#96;",
  };

  const SAFE_TONES = new Set(["ok", "warn", "danger", "accent", "teal", "violet", "muted"]);

  function t(key, params) {
    return global.UnpackI18n ? global.UnpackI18n.t(key, params) : key;
  }

  function esc(val) {
    if (val === null || val === undefined) return "";
    return String(val).replace(/[&<>"'`]/g, (ch) => ESC_MAP[ch]);
  }

  function safeTone(tone, fallback = "muted") {
    const k = String(tone || "").toLowerCase();
    return SAFE_TONES.has(k) ? k : fallback;
  }

  function safeUrl(rawUrl) {
    const s = String(rawUrl || "").trim();
    if (!s || s === "#") return "#";
    if (s.startsWith("/api/") && !s.startsWith("//") && !/[\x00-\x1f]/.test(s)) {
      return esc(s);
    }
    return "#";
  }

  function fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString();
  }

  function badge(text, tone = "muted") {
    return `<span class="badge badge-${safeTone(tone)}">${esc(text)}</span>`;
  }

  function protectionBadge(level) {
    const tones = {
      vmp: "danger",
      dex2c: "teal",
      function_extraction: "warn",
      dex_encryption: "accent",
      none: "ok",
      unknown: "muted",
    };
    const key = String(level || "none").toLowerCase();
    const tone = tones[key] || "muted";
    const label = tones[key] ? t(`badge.${key}`) : String(level || "NONE").toUpperCase();
    return badge(label, tone);
  }

  function severityBadge(sev) {
    const s = String(sev || "info").toLowerCase();
    const tone =
      s === "critical" || s === "high"
        ? "danger"
        : s === "medium"
        ? "warn"
        : s === "ok" || s === "pass"
        ? "ok"
        : "accent";
    return badge(s.toUpperCase(), tone);
  }

  function healthBadge(health) {
    const h = String(health || "ok").toLowerCase();
    if (h === "vmp" || h === "vmp_stub") return badge("VMP", "danger");
    if (h === "nop") return badge("NOP", "warn");
    if (h === "native" || h === "abstract") return badge(h.toUpperCase(), "teal");
    if (h === "empty") return badge("EMPTY", "muted");
    return badge("OK", "ok");
  }

  function kindBadge(kind) {
    const tones = { apk: "accent", dex: "teal", dex_dir: "ok" };
    const k = String(kind || "").toLowerCase();
    const tone = tones[k] || "muted";
    const label = tones[k] ? t(`badge.${k}`) : String(kind || "").toUpperCase();
    return badge(label, tone);
  }

  function ringGauge(pct, label, tone = "accent", displayText = null) {
    const clamped = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
    const textStr =
      displayText !== null && displayText !== undefined && String(displayText).trim() !== ""
        ? String(displayText).trim()
        : `${clamped}%`;
    const fontSize = textStr.length >= 7 ? "9.8" : textStr.length >= 6 ? "10.5" : "13";
    const r = 26;
    const c = 2 * Math.PI * r;
    const offset = c * (1 - clamped / 100);
    const st = safeTone(tone, "accent");
    const colorVar =
      st === "danger"
        ? "var(--danger)"
        : st === "warn"
        ? "var(--warn)"
        : st === "ok"
        ? "var(--ok)"
        : st === "teal" || st === "violet"
        ? "var(--teal)"
        : "var(--accent)";
    return `
      <div class="gauge-box">
        <svg width="66" height="66" viewBox="0 0 66 66" aria-label="${esc(label)} ${esc(textStr)}">
          <circle cx="33" cy="33" r="${r}" fill="none" stroke="var(--border)" stroke-width="5"/>
          <circle cx="33" cy="33" r="${r}" fill="none" stroke="${colorVar}" stroke-width="5"
            stroke-linecap="round" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"
            transform="rotate(-90 33 33)"/>
          <text x="33" y="37" text-anchor="middle" fill="var(--text-primary)"
            font-family="var(--font-mono)" font-size="${fontSize}" font-weight="700">${esc(textStr)}</text>
        </svg>
        <div class="gauge-lbl">${esc(label)}</div>
      </div>
    `;
  }

  function normalizeDumpCliFlags(engine, rawFlags) {
    const rawTokens = [];
    if (Array.isArray(rawFlags)) {
      rawFlags.forEach((item) => {
        String(item || "")
          .trim()
          .split(/\s+/)
          .filter(Boolean)
          .forEach((tok) => rawTokens.push(tok));
      });
    } else if (typeof rawFlags === "string" && rawFlags.trim()) {
      rawFlags
        .trim()
        .split(/\s+/)
        .filter(Boolean)
        .forEach((tok) => rawTokens.push(tok));
    }

    let flagEngine = "";
    const extraFlags = [];
    const seenStandalone = new Set();

    for (let i = 0; i < rawTokens.length; i++) {
      const tok = rawTokens[i];
      if (tok === "-e" || tok === "--engine") {
        const nextTok = i + 1 < rawTokens.length ? rawTokens[i + 1] : "";
        if (nextTok && !nextTok.startsWith("-")) {
          if (!flagEngine) flagEngine = nextTok;
          i += 1;
        }
        continue;
      }
      if (tok.startsWith("-e=") || tok.startsWith("--engine=")) {
        const val = tok.slice(tok.indexOf("=") + 1).trim();
        if (val && !flagEngine) flagEngine = val;
        continue;
      }
      const nextIsValue =
        tok.startsWith("-") &&
        !tok.includes("=") &&
        i + 1 < rawTokens.length &&
        !rawTokens[i + 1].startsWith("-");
      if (nextIsValue) {
        extraFlags.push(tok, rawTokens[i + 1]);
        i += 1;
        continue;
      }
      if (!seenStandalone.has(tok)) {
        seenStandalone.add(tok);
        extraFlags.push(tok);
      }
    }

    const cleanEngine = String(engine || flagEngine || "")
      .replace(/^(?:-e|--engine)(?:=|\s+)/, "")
      .trim();
    return cleanEngine ? ["-e", cleanEngine, ...extraFlags] : extraFlags;
  }

  function buildDumpCliCommand(sampleName, engine, rawFlags) {
    const target = `"${String(sampleName || "app.apk").replace(/"/g, '\\"')}"`;
    const flags = normalizeDumpCliFlags(engine, rawFlags);
    return `unpack dump ${target}${flags.length ? ` ${flags.join(" ")}` : ""}`;
  }

  function dexNaturalCompare(aName, bName) {
    const parseKey = (raw) => {
      let base = String(raw || "").trim().split("/").pop() || "";
      let prefix = "";
      if (base.includes("__")) {
        const idx = base.indexOf("__");
        const candBase = base.slice(idx + 2);
        if (candBase.toLowerCase().endsWith(".dex")) {
          prefix = base.slice(0, idx).toLowerCase();
          base = candBase;
        }
      }
      const m = /^classes(\d*)\.dex$/i.exec(base);
      return {
        prefixTier: prefix ? 1 : 0,
        prefix,
        dexTier: m ? 0 : 1,
        dexNum: m ? (m[1] ? Number(m[1]) : 1) : 0,
        baseLower: base.toLowerCase(),
      };
    };
    const ka = parseKey(aName);
    const kb = parseKey(bName);
    if (ka.prefixTier !== kb.prefixTier) return ka.prefixTier - kb.prefixTier;
    if (ka.prefix !== kb.prefix) return ka.prefix.localeCompare(kb.prefix);
    if (ka.dexTier !== kb.dexTier) return ka.dexTier - kb.dexTier;
    if (ka.dexTier === 0 && ka.dexNum !== kb.dexNum) return ka.dexNum - kb.dexNum;
    return ka.baseLower.localeCompare(kb.baseLower, undefined, { numeric: true });
  }

  function kpi(label, value, sub = "", tone = "") {
    const toneCls = tone ? ` kpi-tone-${safeTone(tone)}` : "";
    return `
      <div class="kpi-card">
        <div class="kpi-label">${esc(label)}</div>
        <div class="kpi-value${toneCls}">${esc(value)}</div>
        ${sub ? `<div class="kpi-sub">${esc(sub)}</div>` : ""}
      </div>
    `;
  }

  function copyChip(rawValue, displayValue, copyLabel = "") {
    const val = String(rawValue || "");
    if (!val) return `<span class="mono" style="color:var(--text-muted)">—</span>`;
    const disp = displayValue !== undefined && displayValue !== null ? String(displayValue) : val;
    return `
      <button class="copy-chip" type="button" data-action="copy-text" data-copy="${esc(val)}" data-copy-label="${esc(copyLabel)}" title="${esc(t("common.click_to_copy"))}: ${esc(val.slice(0, 120))}">
        <span class="copy-chip-text">${esc(disp)}</span>
        <span class="copy-chip-ico" aria-hidden="true">⧉</span>
      </button>
    `;
  }

  function cliCommandBar(cmdText, label = "CLI") {
    const cmd = String(cmdText || "").trim();
    if (!cmd) return "";
    return `
      <div class="cli-cmd-bar">
        <div class="cli-cmd-code" title="${esc(cmd)}">
          <span class="cli-cmd-prompt">$</span>
          <span>${esc(cmd)}</span>
        </div>
        <button class="btn btn-subtle btn-xs" type="button" data-action="copy-text" data-copy="${esc(cmd)}" data-copy-label="${esc(label)}">
          ⧉ ${esc(t("common.copy_cli"))}
        </button>
      </div>
    `;
  }

  function skeletonPanel(lines = 4) {
    const widths = ["med", "", "short", "med", ""];
    const items = [];
    for (let i = 0; i < lines; i++) {
      const cls = widths[i % widths.length];
      items.push(`<div class="skeleton-line ${cls}"></div>`);
    }
    return `<div class="panel"><div class="skeleton-stack" aria-busy="true">${items.join("")}</div></div>`;
  }

  function errorBanner(message, retryAction = "") {
    if (!message) return "";
    return `
      <div class="error-banner" role="alert">
        <div>
          <span class="error-banner-title">${esc(t("common.error_prefix"))}</span>
          <span>${esc(message)}</span>
        </div>
        ${
          retryAction
            ? `<button class="btn btn-subtle btn-xs" type="button" data-action="${esc(retryAction)}">${esc(t("common.retry"))}</button>`
            : ""
        }
      </div>
    `;
  }

  function emptyState(title, desc, actionHtml = "") {
    return `
      <div class="empty-state">
        <h3>${esc(title)}</h3>
        <p>${esc(desc)}</p>
        ${actionHtml}
      </div>
    `;
  }

  function requireSamplePrompt(viewTitle) {
    return emptyState(
      t("common.require_sample.title", { view: viewTitle }),
      t("common.require_sample.desc"),
      `<button class="btn btn-primary" type="button" data-action="nav" data-view="samples">${esc(t("common.require_sample.btn"))}</button>`
    );
  }

  function toast(message, tone = "accent") {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${safeTone(tone, "accent")}`;
    el.textContent = String(message || "");
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.2s";
      setTimeout(() => el.remove(), 220);
    }, 3200);
  }

  async function copyText(text, label = "") {
    const str = String(text || "");
    if (!str) return false;
    let ok = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(str);
        ok = true;
      }
    } catch (_) {
      ok = false;
    }
    if (!ok) {
      try {
        const ta = document.createElement("textarea");
        ta.value = str;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand("copy");
        ta.remove();
      } catch (_) {
        ok = false;
      }
    }
    toast(
      label ? t("toast.copied_item", { label }) : t("toast.copied"),
      ok ? "ok" : "warn"
    );
    return ok;
  }

  let modalPrevFocus = null;

  function openModal(title, bodyHtml) {
    const backdrop = document.getElementById("modalBackdrop");
    const tEl = document.getElementById("modalTitle");
    const bEl = document.getElementById("modalBody");
    if (!backdrop || !tEl || !bEl) return;
    if (backdrop.hidden) modalPrevFocus = document.activeElement;
    tEl.textContent = title;
    bEl.innerHTML = bodyHtml;
    backdrop.hidden = false;
    const closeBtn = document.getElementById("btnCloseModal");
    if (closeBtn) closeBtn.focus();
  }

  function closeModal() {
    const backdrop = document.getElementById("modalBackdrop");
    if (backdrop) backdrop.hidden = true;
    if (global.UnpackWorkspace) global.UnpackWorkspace.onModalClosed();
    if (global.UnpackAI) global.UnpackAI.onModalClosed();
    if (modalPrevFocus && typeof modalPrevFocus.focus === "function") {
      try {
        modalPrevFocus.focus();
      } catch (_) {}
      modalPrevFocus = null;
    }
  }

  let activeDialogResolve = null;
  let dialogPrevFocus = null;

  function closeDialog(result = null) {
    const backdrop = document.getElementById("dialogBackdrop");
    if (backdrop) backdrop.hidden = true;
    const resolver = activeDialogResolve;
    activeDialogResolve = null;
    if (dialogPrevFocus && typeof dialogPrevFocus.focus === "function") {
      try {
        dialogPrevFocus.focus();
      } catch (_) {}
      dialogPrevFocus = null;
    }
    if (resolver) resolver(result);
  }

  function confirmModal({ title, message, confirmText, cancelText, danger = true }) {
    const backdrop = document.getElementById("dialogBackdrop");
    const tEl = document.getElementById("dialogTitle");
    const bEl = document.getElementById("dialogBody");
    if (!backdrop || !tEl || !bEl) return Promise.resolve(false);
    if (activeDialogResolve) closeDialog(false);

    dialogPrevFocus = document.activeElement;
    tEl.textContent = title || t("dialog.confirm_delete_title");
    bEl.innerHTML = `
      <p class="dialog-msg">${esc(message || "")}</p>
      <div class="dialog-actions">
        <button class="btn btn-subtle btn-sm" type="button" id="dialogBtnCancel">${esc(cancelText || t("dialog.cancel_btn"))}</button>
        <button class="btn ${danger ? "btn-danger" : "btn-primary"} btn-sm" type="button" id="dialogBtnOk">${esc(confirmText || t("dialog.confirm_btn"))}</button>
      </div>
    `;
    backdrop.hidden = false;

    return new Promise((resolve) => {
      activeDialogResolve = resolve;
      const okBtn = document.getElementById("dialogBtnOk");
      const cancelBtn = document.getElementById("dialogBtnCancel");
      okBtn?.addEventListener("click", () => closeDialog(true), { once: true });
      cancelBtn?.addEventListener("click", () => closeDialog(false), { once: true });
      (cancelBtn || okBtn)?.focus();
    });
  }

  function promptModal({ title, value = "", placeholder = "", confirmText, cancelText }) {
    const backdrop = document.getElementById("dialogBackdrop");
    const tEl = document.getElementById("dialogTitle");
    const bEl = document.getElementById("dialogBody");
    if (!backdrop || !tEl || !bEl) return Promise.resolve(null);
    if (activeDialogResolve) closeDialog(null);

    dialogPrevFocus = document.activeElement;
    tEl.textContent = title || t("dialog.rename_ws_title");
    bEl.innerHTML = `
      <input type="text" class="input" id="dialogPromptInput" value="${esc(value)}" placeholder="${esc(placeholder)}" style="width:100%">
      <div class="dialog-actions">
        <button class="btn btn-subtle btn-sm" type="button" id="dialogBtnCancel">${esc(cancelText || t("dialog.cancel_btn"))}</button>
        <button class="btn btn-primary btn-sm" type="button" id="dialogBtnOk">${esc(confirmText || t("dialog.save_btn"))}</button>
      </div>
    `;
    backdrop.hidden = false;

    return new Promise((resolve) => {
      activeDialogResolve = resolve;
      const inp = document.getElementById("dialogPromptInput");
      const okBtn = document.getElementById("dialogBtnOk");
      const cancelBtn = document.getElementById("dialogBtnCancel");
      const submit = () => closeDialog((inp?.value || "").trim());
      okBtn?.addEventListener("click", submit, { once: true });
      cancelBtn?.addEventListener("click", () => closeDialog(null), { once: true });
      inp?.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          submit();
        }
      });
      if (inp) {
        inp.focus();
        inp.select();
      }
    });
  }

  global.UnpackUI = {
    esc,
    safeTone,
    safeUrl,
    fmtBytes,
    fmtNum,
    badge,
    protectionBadge,
    severityBadge,
    healthBadge,
    kindBadge,
    ringGauge,
    normalizeDumpCliFlags,
    buildDumpCliCommand,
    dexNaturalCompare,
    kpi,
    copyChip,
    cliCommandBar,
    skeletonPanel,
    errorBanner,
    emptyState,
    requireSamplePrompt,
    toast,
    copyText,
    openModal,
    closeModal,
    closeDialog,
    confirmModal,
    promptModal,
  };
})(window);
