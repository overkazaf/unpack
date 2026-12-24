/**
 * UNPACK Studio — All 7 Workspace Views + Task Drawer, Doctor & Shortcuts Modals (100% Bilingual & XSS-Safe)
 */
(function (global) {
  "use strict";

  const UI = global.UnpackUI;
  const Store = global.UnpackStore;
  const esc = UI.esc;
  const safeUrl = UI.safeUrl;

  function t(key, params) {
    return global.UnpackI18n ? global.UnpackI18n.t(key, params) : key;
  }

  function formatIocItem(item) {
    if (typeof item === "string") return { value: item, count: null, callers: [], subcategory: "", severity: "" };
    if (item && typeof item === "object") {
      return {
        value: String(item.value || ""),
        count: item.caller_count !== undefined && item.caller_count !== null ? Number(item.caller_count) : null,
        callers: Array.isArray(item.callers) ? item.callers : [],
        subcategory: String(item.subcategory || ""),
        severity: String(item.severity || ""),
      };
    }
    return { value: String(item || ""), count: null, callers: [], subcategory: "", severity: "" };
  }

  // =========================================================================
  // 1. Samples & Intake Workspace
  // =========================================================================

  function buildLocalRowsHtml(filteredLocal) {
    return filteredLocal
      .map(
        (it) => `
          <tr>
            <td>
              <div class="mono" style="font-weight:500">${esc(it.name)}</div>
              <div style="font-size:11px;color:var(--text-muted)">${esc(it.display_path)}</div>
            </td>
            <td>${UI.kindBadge(it.kind)}</td>
            <td class="mono num">${it.dex_count ? `${Number(it.dex_count)} DEX` : "—"}</td>
            <td class="mono num">${esc(UI.fmtBytes(it.size_bytes))}</td>
            <td class="num">
              <button class="btn btn-primary btn-xs" type="button" data-action="import-local" data-path="${esc(it.path)}">${esc(t("samples.local.import_btn"))}</button>
            </td>
          </tr>
        `
      )
      .join("");
  }

  function renderSamplesView() {
    const samples = Store.samples || [];
    const localItems = (Store.localLibrary && Store.localLibrary.items) || [];
    const filterQ = (Store.localFilter || "").trim().toLowerCase();
    const kindF = Store.localKindFilter || "all";

    const filteredLocal = localItems.filter((it) => {
      if (kindF !== "all" && it.kind !== kindF) return false;
      if (filterQ && !`${it.name} ${it.display_path}`.toLowerCase().includes(filterQ)) return false;
      return true;
    });

    const vaultRows = samples
      .map((s) => {
        const isActive = s.id === Store.activeSampleId;
        const offlineBadge =
          s.file_available === false
            ? ` <span class="badge badge-teal" title="${esc(t("samples.badge.offline_tip"))}">${esc(t("samples.badge.offline"))}</span>`
            : "";
        return `
          <tr class="${isActive ? "selected" : ""}">
            <td>
              <div class="mono" style="font-weight:600">${esc(s.name)}${offlineBadge}</div>
              <div style="font-size:11px;color:var(--text-muted);display:flex;align-items:center;gap:6px;margin-top:2px;flex-wrap:wrap">
                <span>${esc(s.display_path)}</span>
                <span>&middot;</span>
                ${UI.copyChip(s.sha256 || s.id, (s.sha256 || s.id).slice(0, 12), "SHA-256")}
              </div>
            </td>
            <td>${UI.kindBadge(s.kind)}</td>
            <td class="mono num">${esc(UI.fmtBytes(s.size_bytes))}</td>
            <td>${s.packer ? UI.badge(s.packer, "accent") : UI.badge("—", "muted")}</td>
            <td>${s.protection_level ? UI.protectionBadge(s.protection_level) : UI.badge(t("common.pending"), "muted")}</td>
            <td class="num">
              <div class="toolbar" style="justify-content:flex-end">
                <button class="btn btn-subtle btn-xs" type="button" data-action="select-sample" data-id="${esc(s.id)}">${esc(isActive ? t("common.open") : t("common.select"))}</button>
                <button class="btn btn-ghost btn-xs" type="button" data-action="delete-sample" data-id="${esc(s.id)}" data-name="${esc(s.name)}" title="${esc(t("samples.vault.remove_tip"))}">✕</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");

    const localRows = buildLocalRowsHtml(filteredLocal);

    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">${esc(t("samples.title"))}</h1>
          <p class="view-subtitle">${esc(t("samples.subtitle"))}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-subtle btn-sm" type="button" data-action="refresh-library">${esc(t("samples.refresh_lib"))}</button>
          <button class="btn btn-primary btn-sm" type="button" data-action="trigger-upload">${esc(t("samples.upload_btn"))}</button>
        </div>
      </div>

      <div class="kpi-strip">
        ${UI.kpi(t("samples.kpi.vault"), samples.length, t("samples.kpi.vault_sub"))}
        ${UI.kpi(t("samples.kpi.local"), localItems.length, (Store.localLibrary.roots || []).join(", ") || t("samples.kpi.local_none"))}
        ${UI.kpi(t("samples.kpi.active"), Store.activeSample ? Store.activeSample.name : t("common.none"), Store.activeSample ? Store.activeSample.kind.toUpperCase() : t("samples.kpi.active_none"))}
        ${UI.kpi(t("samples.kpi.jobs"), Store.jobs.filter((j) => j.status === "running").length, t("samples.kpi.jobs_sub", { count: Store.jobs.length }))}
      </div>

      <div class="tabs">
        <button class="tab-btn ${(Store.samplesTab || "intake") === "intake" ? "active" : ""}" type="button" data-action="samples-tab" data-tab="intake">${esc(t("ws.samples_tab.intake"))}</button>
        <button class="tab-btn ${Store.samplesTab === "history" ? "active" : ""}" type="button" data-action="samples-tab" data-tab="history">${esc(t("ws.samples_tab.history", { count: ((Store.workspaceHistory || {}).samples || []).length }))}</button>
      </div>

      ${
        Store.samplesTab === "history" && global.UnpackWorkspace
          ? global.UnpackWorkspace.renderHistoryPanel()
          : `
      <div id="tourSamplesLibrary">
        <div class="panel">
          <div class="panel-body">
            <div class="dropzone" id="uploadDropzone" data-action="trigger-upload">
              <h3>${esc(t("samples.dropzone.title"))}</h3>
              <p>${esc(t("samples.dropzone.desc"))}</p>
              <input type="file" id="studioFileInput" accept=".apk,.apks,.xapk,.dex" multiple>
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">${esc(t("samples.vault.title"))} ${UI.badge(String(samples.length), "accent")}</div>
          </div>
          <div class="panel-body-flush">
            ${
              samples.length
                ? `<div class="table-wrap"><table class="data-table">
                    <thead><tr><th>${esc(t("samples.vault.col.sample"))}</th><th>${esc(t("common.type"))}</th><th class="num">${esc(t("common.size"))}</th><th>${esc(t("samples.vault.col.packer"))}</th><th>${esc(t("samples.vault.col.protection"))}</th><th class="num">${esc(t("common.actions"))}</th></tr></thead>
                    <tbody>${vaultRows}</tbody>
                  </table></div>`
                : `<div class="panel-body" style="color:var(--text-secondary)">${esc(t("samples.vault.empty"))}</div>`
            }
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">${esc(t("samples.local.title"))} <span class="badge badge-muted" id="localLibraryCount">${filteredLocal.length}</span></div>
            <div class="toolbar">
              <select class="select select-sm" id="localKindFilter" aria-label="${esc(t("common.type"))}">
                <option value="all" ${kindF === "all" ? "selected" : ""}>${esc(t("samples.local.all"))}</option>
                <option value="apk" ${kindF === "apk" ? "selected" : ""}>${esc(t("samples.local.apks"))}</option>
                <option value="dex_dir" ${kindF === "dex_dir" ? "selected" : ""}>${esc(t("samples.local.dex_dirs"))}</option>
                <option value="dex" ${kindF === "dex" ? "selected" : ""}>${esc(t("samples.local.dex"))}</option>
              </select>
              <div class="search-input-wrap" style="width:220px">
                <input type="search" class="input input-sm" id="localSearchInput" data-primary-filter="1" placeholder="${esc(t("samples.local.search_ph"))}" value="${esc(Store.localFilter)}">
                <span class="search-kbd-hint mono">/</span>
              </div>
            </div>
          </div>
          <div class="panel-body-flush" id="localLibraryBody">
            ${
              filteredLocal.length
                ? `<div class="table-wrap"><table class="data-table">
                    <thead><tr><th>${esc(t("samples.local.col.target"))}</th><th>${esc(t("common.type"))}</th><th class="num">${esc(t("samples.local.col.dex"))}</th><th class="num">${esc(t("common.size"))}</th><th class="num">${esc(t("samples.local.col.action"))}</th></tr></thead>
                    <tbody id="localLibraryTbody">${localRows}</tbody>
                  </table></div>`
                : `<div class="panel-body" style="color:var(--text-secondary)">${esc(t("samples.local.empty"))}</div>`
            }
          </div>
        </div>
      </div>`
      }
    `;
  }

  // =========================================================================
  // 2. Scan & Packer Intelligence Workspace
  // =========================================================================

  function renderOverviewView() {
    const sample = Store.activeSample;
    if (!sample) return UI.requireSamplePrompt(t("nav.overview"));

    const scan = sample.scan_result;
    const insp = sample.inspect_result;
    const isApk = sample.kind === "apk";

    const confPct = scan ? Math.round((Number(scan.confidence) || 0) * 100) : 0;
    const packerScore =
      scan && scan.risk_score !== undefined && scan.risk_score !== null
        ? Math.max(0, Math.min(100, Math.round(Number(scan.risk_score) || 0)))
        : sample.packer_risk_score !== undefined && sample.packer_risk_score !== null
        ? Math.max(0, Math.min(100, Math.round(Number(sample.packer_risk_score) || 0)))
        : null;
    const staticScore = insp
      ? Math.max(0, Math.min(100, Math.round(Number(insp.manifest_security_score ?? insp.risk_score ?? 0))))
      : sample.static_risk_score !== undefined && sample.static_risk_score !== null
      ? Math.max(0, Math.min(100, Math.round(Number(sample.static_risk_score) || 0)))
      : null;
    const staticGrade = String(
      (insp && (insp.manifest_security_grade || insp.risk_grade)) || sample.static_risk_grade || "A"
    );
    const riskScore =
      sample.risk_score !== undefined && sample.risk_score !== null
        ? Math.max(0, Math.min(100, Math.round(Number(sample.risk_score) || 0)))
        : Math.max(packerScore || 0, staticScore || 0);
    const sevClass = riskScore >= 70 ? "sev-danger" : riskScore >= 40 ? "sev-warn" : "sev-ok";
    const confTone = confPct >= 60 ? "ok" : confPct >= 25 ? "warn" : "muted";
    const packerTone = (packerScore || 0) >= 70 ? "danger" : (packerScore || 0) >= 40 ? "warn" : "ok";
    const riskTone = riskScore >= 70 ? "danger" : riskScore >= 40 ? "warn" : "ok";
    const staticTone = (staticScore || 0) >= 70 ? "danger" : (staticScore || 0) >= 40 ? "warn" : "ok";

    const breakdownRows =
      scan && scan.score_breakdown
        ? scan.score_breakdown
            .map((b) => {
              const scVal = Number(b.score || 0);
              const maxVal = Number(b.max || 0);
              const pct = maxVal > 0 ? Math.min(100, Math.round((scVal / maxVal) * 100)) : 0;
              return `
                <tr>
                  <td>${esc(b.dimension)}</td>
                  <td class="mono num">${scVal.toFixed(1)}</td>
                  <td class="mono num">${maxVal.toFixed(1)}</td>
                  <td style="width:140px"><div class="bar-track"><div class="bar-seg ${b.matched ? "ok" : "accent"}" style="width:${pct}%"></div></div></td>
                  <td>${b.matched ? UI.badge(t("badge.hit"), "ok") : UI.badge(t("badge.miss"), "muted")}</td>
                </tr>
              `;
            })
            .join("")
        : "";

    const candidateRows =
      scan && scan.all_candidates && scan.all_candidates.length
        ? scan.all_candidates
            .map(
              (c) => `
                <tr>
                  <td style="font-weight:600">${esc(c.name)}</td>
                  <td class="mono num">${Number(c.score || 0).toFixed(1)}</td>
                  <td class="mono" style="font-size:11.5px;color:var(--text-secondary)">${esc((c.signatures || []).join(", "))}</td>
                </tr>
              `
            )
            .join("")
        : "";

    const manifest = (insp && insp.manifest) || {};
    const signing = (insp && insp.signing) || {};
    const perms = (insp && insp.permissions) || [];
    const dangerousPerms = perms.filter(
      (p) => p.protection_level === "dangerous" || p.level === "dangerous"
    );
    const findings = (insp && insp.findings) || [];
    const signingSchemes =
      signing.schemes && signing.schemes.length
        ? signing.schemes
        : [
            (signing.v1_signed || signing.v1) && "v1",
            (signing.v2_signed || signing.v2) && "v2",
            (signing.v3_signed || signing.v3) && "v3",
            signing.v31_signed && "v3.1",
          ].filter(Boolean);

    const pkgName = manifest.package || manifest.package_name || "";
    const appClass = (scan && scan.app_class) || manifest.application_class || "";
    const rawRecFlags = scan ? scan.recommended_flags || scan.recommended_args || [] : [];
    const normFlagTokens =
      scan && (scan.packer_name || (Array.isArray(rawRecFlags) && rawRecFlags.length))
        ? UI.normalizeDumpCliFlags(scan.recommended_engine, rawRecFlags)
        : [];
    const recFlags = normFlagTokens.join(" ");
    const confTier = String((scan && scan.confidence_tier) || "").trim();
    const antiFrida = String((scan && scan.anti_frida_risk) || "").trim();
    const antiFridaTone =
      antiFrida === "extreme" || antiFrida === "high" ? "danger" : antiFrida === "medium" ? "warn" : "ok";
    const detectedFrameworks =
      (scan && Array.isArray(scan.detected_frameworks) && scan.detected_frameworks.length
        ? scan.detected_frameworks
        : insp && Array.isArray(insp.frameworks)
        ? insp.frameworks
        : []) || [];
    const nativeObfuscators = (scan && Array.isArray(scan.native_obfuscators) ? scan.native_obfuscators : []) || [];
    const cliCmd = isApk
      ? scan && scan.packer_name && (scan.recommended_engine || normFlagTokens.length)
        ? UI.buildDumpCliCommand(sample.name, scan.recommended_engine, rawRecFlags)
        : `unpack scan "${sample.name}" --verbose && unpack inspect "${sample.name}"`
      : `unpack inspect "${sample.name}"`;

    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">${esc(t("overview.title"))}</h1>
          <div class="view-subtitle mono">
            <span>${esc(sample.name)}</span>
            <span>&middot;</span>
            <span>SHA-256</span>
            ${UI.copyChip(sample.sha256, `${(sample.sha256 || "").slice(0, 16)}…`, "SHA-256")}
            ${pkgName ? `<span>&middot;</span>${UI.copyChip(pkgName, pkgName, t("overview.manifest.package"))}` : ""}
          </div>
        </div>
        <div class="view-actions">
          ${isApk ? `<button class="btn btn-primary btn-sm" type="button" data-action="run-scan" ${Store.busy.scan ? "disabled" : ""}>${esc(Store.busy.scan ? t("overview.scanning") : t("overview.run_scan"))}</button>` : ""}
          <button class="btn btn-subtle btn-sm" type="button" data-action="run-inspect" ${Store.busy.inspect ? "disabled" : ""}>${esc(Store.busy.inspect ? t("overview.inspecting") : t("overview.refresh_intel"))}</button>
          <button class="btn btn-subtle btn-sm" type="button" data-action="nav" data-view="pipeline">${esc(t("overview.open_pipeline"))}</button>
          <button class="btn btn-subtle btn-sm" type="button" data-action="nav" data-view="inspector">${esc(t("overview.open_inspector"))}</button>
          <button class="btn btn-subtle btn-sm" type="button" data-action="nav" data-view="reports">${esc(t("overview.export_report"))}</button>
        </div>
      </div>

      ${UI.errorBanner(Store.errors.overview, isApk ? "run-scan" : "run-inspect")}
      ${UI.cliCommandBar(cliCmd, "CLI")}

      <div id="tourVerdictBanner">
        <div class="verdict-banner ${sevClass}">
          <div>
            <div class="verdict-kicker">${esc(t("overview.verdict.kicker"))}</div>
            <div class="verdict-title">
              <span>${esc(scan ? scan.packer_name || t("overview.verdict.no_packer") : isApk ? t("overview.verdict.not_scanned") : t("overview.verdict.dex_ready"))}</span>
              ${scan && scan.packer_version ? UI.badge(scan.packer_version, "accent") : ""}
              ${scan ? UI.protectionBadge(scan.protection_level) : ""}
              ${confTier && confTier !== "none" ? UI.badge(`${t("overview.strategy.conf_tier")}: ${confTier.toUpperCase()}`, confTier === "high" ? "ok" : "accent") : ""}
              ${antiFrida ? UI.badge(`${t("overview.strategy.anti_frida")}: ${antiFrida.toUpperCase()}`, antiFridaTone) : ""}
            </div>
            <div class="verdict-desc">${esc(
              (scan && (scan.strategy_reason || scan.details)) ||
                (isApk ? t("overview.verdict.desc_apk") : t("overview.verdict.desc_dex"))
            )}</div>
            ${
              detectedFrameworks.length || nativeObfuscators.length
                ? `<div class="toolbar" style="margin-top:8px">
                    ${detectedFrameworks.map((fw) => UI.badge(fw, "teal")).join("")}
                    ${nativeObfuscators.map((obf) => UI.badge(obf, "warn")).join("")}
                  </div>`
                : ""
            }
          </div>
          <div class="gauge-group">
            ${scan ? UI.ringGauge(confPct, t("overview.gauge.confidence"), confTone) : ""}
            ${scan && packerScore !== null && insp && packerScore !== riskScore ? UI.ringGauge(packerScore, t("overview.gauge.packer_risk"), packerTone, `${packerScore}/100`) : ""}
            ${UI.ringGauge(riskScore, t("overview.gauge.risk"), riskTone, `${riskScore}/100`)}
          </div>
        </div>

        ${
          scan
            ? `
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head">
                <div class="panel-title">${esc(t("overview.evidence.title"))}</div>
                ${UI.badge(t("overview.evidence.sigs", { count: (scan.matched_signatures || []).length }), "accent")}
              </div>
              <div class="panel-body-flush">
                <table class="data-table">
                  <thead><tr><th>${esc(t("overview.evidence.dim"))}</th><th class="num">${esc(t("overview.evidence.score"))}</th><th class="num">${esc(t("overview.evidence.max"))}</th><th>${esc(t("overview.evidence.weight"))}</th><th>${esc(t("common.status"))}</th></tr></thead>
                  <tbody>${breakdownRows || `<tr><td colspan="5" style="color:var(--text-muted)">${esc(t("overview.evidence.empty"))}</td></tr>`}</tbody>
                </table>
              </div>
              ${
                scan.matched_signatures && scan.matched_signatures.length
                  ? `<div class="panel-body" style="border-top:1px solid var(--border)">
                      <div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px">${esc(t("overview.evidence.matched"))}</div>
                      <div class="toolbar">${scan.matched_signatures.map((s) => UI.badge(s, "accent")).join("")}</div>
                    </div>`
                  : ""
              }
            </div>

            <div class="panel">
              <div class="panel-head">
                <div class="panel-title">${esc(t("overview.strategy.title"))}</div>
                ${scan.recommended_engine ? UI.badge(`ENGINE: ${String(scan.recommended_engine).toUpperCase()}`, "ok") : ""}
              </div>
              <div class="panel-body">
                <div class="kv-list" style="margin-bottom:14px">
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.app_class"))}</span><span class="kv-v">${appClass ? UI.copyChip(appClass, appClass, t("overview.strategy.app_class")) : "—"}</span></div>
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.rec_engine"))}</span><span class="kv-v">${esc(scan.recommended_engine || "auto")}</span></div>
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.flags"))}</span><span class="kv-v">${recFlags ? UI.copyChip(recFlags, recFlags, t("overview.strategy.flags")) : esc(t("common.none"))}</span></div>
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.conf_tier"))}</span><span class="kv-v">${confTier ? UI.badge(confTier.toUpperCase(), confTier === "high" ? "ok" : "muted") : "—"}</span></div>
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.anti_frida"))}</span><span class="kv-v">${antiFrida ? UI.badge(antiFrida.toUpperCase(), antiFridaTone) : "—"}</span></div>
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.frameworks"))}</span><span class="kv-v">${detectedFrameworks.length ? detectedFrameworks.map((fw) => UI.badge(fw, "teal")).join(" ") : esc(t("common.none"))}</span></div>
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.native_obf"))}</span><span class="kv-v">${nativeObfuscators.length ? nativeObfuscators.map((obf) => UI.badge(obf, "warn")).join(" ") : esc(t("common.none"))}</span></div>
                  <div class="kv-row"><span class="kv-k">${esc(t("overview.strategy.assets"))}</span><span class="kv-v">${Number((scan.suspicious_assets || []).length)}</span></div>
                </div>
                ${
                  candidateRows
                    ? `<div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px">${esc(t("overview.strategy.candidates"))}</div>
                       <table class="data-table"><thead><tr><th>${esc(t("overview.strategy.vendor"))}</th><th class="num">${esc(t("overview.evidence.score"))}</th><th>${esc(t("overview.strategy.signatures"))}</th></tr></thead><tbody>${candidateRows}</tbody></table>`
                    : `<div style="color:var(--text-muted);font-size:12px">${esc(t("overview.strategy.no_candidates"))}</div>`
                }
              </div>
            </div>
          </div>
        `
            : Store.busy.scan
            ? UI.skeletonPanel(4)
            : ""
        }
      </div>

      ${
        insp
          ? `
        <div class="grid-2">
          <div class="panel">
            <div class="panel-head">
              <div class="panel-title">${esc(t("overview.manifest.title"))}</div>
              ${UI.badge(t("overview.manifest.grade_score", { grade: staticGrade, score: staticScore ?? 0 }), staticTone)}
            </div>
            <div class="panel-body">
              <div class="kv-list">
                <div class="kv-row"><span class="kv-k">${esc(t("overview.manifest.package"))}</span><span class="kv-v">${pkgName ? UI.copyChip(pkgName, pkgName, t("overview.manifest.package")) : "—"}</span></div>
                <div class="kv-row"><span class="kv-k">${esc(t("overview.manifest.version"))}</span><span class="kv-v">${esc(manifest.version_name || "—")} (${esc(manifest.version_code || "—")})</span></div>
                <div class="kv-row"><span class="kv-k">${esc(t("overview.manifest.sdk"))}</span><span class="kv-v">${esc(manifest.min_sdk || "—")} / ${esc(manifest.target_sdk || "—")}</span></div>
                <div class="kv-row"><span class="kv-k">${esc(t("overview.manifest.debuggable"))}</span><span class="kv-v">${manifest.debuggable ? UI.badge("TRUE", "danger") : UI.badge("FALSE", "ok")}</span></div>
                <div class="kv-row"><span class="kv-k">${esc(t("overview.manifest.signing"))}</span><span class="kv-v">${
                  signingSchemes.length
                    ? `${esc(signingSchemes.join(" / "))}${signing.is_debug_cert ? " " + UI.badge("DEBUG CERT", "warn") : ""}`
                    : esc(t("overview.manifest.unsigned"))
                }</span></div>
                <div class="kv-row"><span class="kv-k">${esc(t("overview.manifest.permissions"))}</span><span class="kv-v">${esc(t("overview.manifest.perms_val", { total: perms.length, dangerous: dangerousPerms.length }))}</span></div>
                <div class="kv-row"><span class="kv-k">${esc(t("overview.manifest.dex_native"))}</span><span class="kv-v">${Number((insp.dex_files || []).length)} DEX &middot; ${Number((insp.native_libs || []).length)} SO</span></div>
              </div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <div class="panel-title">${esc(t("overview.findings.title"))}</div>
              ${UI.badge(String(findings.length), findings.length ? "warn" : "ok")}
            </div>
            <div class="panel-body-flush">
              ${
                findings.length
                  ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("overview.findings.severity"))}</th><th>${esc(t("overview.findings.finding"))}</th><th>${esc(t("common.detail"))}</th></tr></thead><tbody>
                      ${findings
                        .map(
                          (f) =>
                            `<tr><td>${UI.severityBadge(f.severity)}</td><td style="font-weight:600">${esc(f.title)}</td><td style="color:var(--text-secondary)">${esc(f.description || f.detail || "")}${f.evidence ? `<div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:2px">${esc(f.evidence)}</div>` : ""}</td></tr>`
                        )
                        .join("")}
                    </tbody></table></div>`
                  : `<div class="panel-body" style="color:var(--text-secondary)">${esc(t("overview.findings.empty"))}</div>`
              }
            </div>
          </div>
        </div>
      `
          : Store.busy.inspect
          ? UI.skeletonPanel(4)
          : ""
      }
      ${global.UnpackAI ? global.UnpackAI.renderEmbeddedCard("scan") : ""}
      ${global.UnpackWorkspace ? global.UnpackWorkspace.renderNotesBookmarksPanel(sample) : ""}
    `;
  }

  // =========================================================================
  // 3. APK & DEX Inspector Workspace (3-Pane Pro Browser)
  // =========================================================================

  function buildDexClassItemsHtml(classesList, selectedClass) {
    if (!classesList || !classesList.length) {
      return `<div style="padding:14px;color:var(--text-muted);font-size:12px">${esc(t("inspector.no_classes"))}</div>`;
    }
    return classesList
      .map((c) => {
        const active = c.name === selectedClass;
        const shortName = String(c.name || "").replace(/^L|;$/g, "").split("/").pop();
        return `
          <button class="list-row-btn ${active ? "active" : ""}" type="button" data-action="select-class" data-class="${esc(c.name)}">
            <div class="list-row-main">
              <span class="mono">${esc(shortName)}</span>
              <span class="list-row-sub mono">${esc(c.package)} &middot; ${Number(c.method_count || 0)}m</span>
            </div>
            ${UI.healthBadge(c.health)}
          </button>
        `;
      })
      .join("");
  }

  function buildDexMethodItemsHtml(detail, methodQuery, selectedMethodKey) {
    if (!detail) {
      return `<div style="padding:14px;color:var(--text-muted);font-size:12px">${esc(t("inspector.select_class_hint"))}</div>`;
    }
    const q = String(methodQuery || "").trim().toLowerCase();
    const methods = (detail.methods || []).filter((m) => {
      if (!q) return true;
      return `${m.name || ""} ${m.signature || ""} ${m.health || ""}`.toLowerCase().includes(q);
    });
    if (!methods.length) {
      return `<div style="padding:14px;color:var(--text-muted);font-size:12px">${esc(t("inspector.no_methods"))}</div>`;
    }
    return methods
      .map((m) => {
        const key = `${m.name}#${m.method_idx}`;
        const active = key === selectedMethodKey;
        return `
          <button class="list-row-btn ${active ? "active" : ""}" type="button"
            data-action="select-method"
            data-class="${esc(detail.name)}"
            data-method="${esc(m.name)}"
            data-idx="${esc(m.method_idx)}">
            <div class="list-row-main">
              <span class="mono">${esc(m.name)}</span>
              <span class="list-row-sub mono">${esc(m.kind)} &middot; ${Number(m.insns_size || 0)}u &middot; r${Number(m.registers_size || 0)}</span>
            </div>
            ${UI.healthBadge(m.health)}
          </button>
        `;
      })
      .join("");
  }

  function buildDexStringsRowsHtml(stringsHits, selectedDex) {
    if (!stringsHits || !stringsHits.length) {
      return `<tr><td colspan="5" style="color:var(--text-muted)">${esc(t("inspector.strings.empty", { dex: selectedDex || "DEX" }))}</td></tr>`;
    }
    return stringsHits
      .map((s) => {
        const idx = Number(s.index ?? s.string_idx ?? 0);
        const cat = String(s.extended_category || s.category || "plain");
        const subcat = String(s.subcategory || "");
        const sev = String(s.severity || "");
        const catTone =
          cat === "secret" || cat === "anti_analysis"
            ? "danger"
            : cat === "url" || cat === "ip" || cat === "weak_crypto" || cat === "dynamic_loading"
            ? "warn"
            : cat === "domain"
            ? "teal"
            : "muted";
        const val = String(s.value || "");
        const len = Number(s.length ?? val.length);
        return `
          <tr>
            <td class="mono" style="color:var(--text-muted)">#${idx}</td>
            <td>
              <div class="toolbar" style="gap:4px">
                ${UI.badge(cat, catTone)}
                ${subcat ? UI.badge(subcat, "muted") : ""}
                ${cat !== "plain" && sev && sev !== "info" ? UI.severityBadge(sev) : ""}
              </div>
            </td>
            <td class="mono" style="word-break:break-all">${esc(val)}</td>
            <td class="mono num">${len}</td>
            <td class="num">
              <button class="btn btn-ghost btn-xs" type="button" data-action="copy-text" data-copy="${esc(val)}" data-copy-label="String #${idx}" title="${esc(t("common.click_to_copy"))}">⧉</button>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function formatDisasmPlainText(dis, selectedDex) {
    if (!dis || !Array.isArray(dis.instructions)) return "";
    const cls = dis.class_descriptor || dis.class_name || "";
    const sig = `${cls}->${dis.method_name || ""}${dis.signature || ""}`;
    const header = `; ${selectedDex || "classes.dex"} :: ${sig} (code_off=0x${Number(dis.code_off || 0).toString(16)}, regs=${Number(dis.registers_size || 0)}, units=${Number(dis.insns_size || 0)})`;
    const body = dis.instructions
      .map((ins) => `${String(ins.offset || "").padEnd(8)} ${String(ins.hex || "").padEnd(24)} ${String(ins.mnemonic || "").padEnd(18)} ${ins.operand || ""}`.trimEnd())
      .join("\n");
    return `${header}\n${body}`;
  }

  function renderInspectorView() {
    const sample = Store.activeSample;
    if (!sample) return UI.requireSamplePrompt(t("nav.inspector"));

    const d = Store.dex;
    const sortedDexList = (d.list || []).slice();
    if (UI.dexNaturalCompare) {
      sortedDexList.sort((a, b) => UI.dexNaturalCompare(a.name, b.name));
    }
    const dexOptions = sortedDexList
      .map(
        (x) =>
          `<option value="${esc(x.name)}" ${x.name === d.selectedDex ? "selected" : ""}>${esc(x.name)} (${Number(x.classes || 0)} cls &middot; ${Number(x.size_kb || 0)} KB)</option>`
      )
      .join("");

    const page = d.classesPage;
    const classesList = (page && page.classes) || [];
    const classItems = buildDexClassItemsHtml(classesList, d.selectedClass);

    const detail = d.classDetail;
    const totalMethods = detail ? (detail.methods || []).length : 0;
    const methodItems = buildDexMethodItemsHtml(detail, d.methodQuery, d.selectedMethodKey);

    const dis = d.disasm;
    let disasmContent = `<div class="panel-body" style="color:var(--text-muted)">${esc(t("inspector.select_method_hint"))}</div>`;
    if (dis) {
      const canonicalClass = dis.class_descriptor || d.selectedClass || dis.class_name || "";
      const fullSig = `${canonicalClass}->${dis.method_name || ""}${dis.signature || ""}`;
      if (dis.instructions && dis.instructions.length) {
        const rows = dis.instructions
          .map((ins) => {
            const mnem = String(ins.mnemonic || "");
            const opCls = mnem.startsWith("invoke")
              ? "op-invoke"
              : mnem.startsWith("return")
              ? "op-ret"
              : mnem === "nop"
              ? "op-nop"
              : "";
            const refK = ["string", "method", "type", "field"].includes(ins.ref_kind) ? `ref-${ins.ref_kind}` : "";
            return `
              <tr>
                <td class="disasm-off">${esc(ins.offset)}</td>
                <td class="disasm-hex">${esc(ins.hex)}</td>
                <td class="disasm-op ${opCls}">${esc(mnem)}</td>
                <td class="disasm-arg ${refK}">${esc(ins.operand || "")}</td>
              </tr>
            `;
          })
          .join("");
        const bmKey = `${d.selectedDex}::${canonicalClass}->${dis.method_name}#${dis.method_idx}`;
        const isBookmarked = (sample.bookmarks || []).some((b) => b.key === bmKey);
        const methodAiBusy = Boolean((Store.aiLoading || {}).method);
        const methodAiList = (sample.ai_analyses || []).filter((a) => a.module === "method");
        const activeMethodAi =
          methodAiList.find((a) => a.id === (Store.aiSelectedByModule || {}).method) || methodAiList[0] || null;
        disasmContent = `
          <div style="padding:8px 12px;border-bottom:1px solid var(--border);background:var(--bg-inset);font-size:11.5px;display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between" class="mono">
            <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
              ${UI.copyChip(fullSig, `${dis.method_name || ""}${dis.signature || ""}`, t("inspector.copy_sig"))}
              <span style="color:var(--text-secondary)">code_off=0x${Number(dis.code_off || 0).toString(16)}</span>
              <span style="color:var(--text-secondary)">regs=${Number(dis.registers_size || 0)}</span>
              <span style="color:var(--text-secondary)">units=${Number(dis.insns_size || 0)}</span>
              ${dis.truncated ? UI.badge("TRUNCATED", "warn") : ""}
            </div>
            <div class="toolbar">
              <button class="btn btn-subtle btn-xs" type="button" data-action="copy-disasm" title="${esc(t("inspector.copy_disasm"))}">
                ⧉ ${esc(t("inspector.copy_disasm"))}
              </button>
              <button class="btn ${isBookmarked ? "btn-primary" : "btn-subtle"} btn-xs" type="button"
                data-action="toggle-bookmark"
                data-dex="${esc(d.selectedDex || "")}"
                data-class="${esc(canonicalClass)}"
                data-method="${esc(dis.method_name || "")}"
                data-idx="${esc(dis.method_idx ?? 0)}">
                ${isBookmarked ? "★" : "☆"} ${esc(isBookmarked ? t("ws.bookmarks.remove") : t("ws.bookmarks.add"))}
              </button>
              <button class="btn btn-primary btn-xs" type="button" data-action="ai-run-method" ${methodAiBusy ? "disabled" : ""}>
                ${esc(methodAiBusy ? t("ai.card.running") : t("ai.mod.method.btn"))}
              </button>
            </div>
          </div>
          ${
            methodAiBusy || activeMethodAi
              ? `<div class="disasm-ai-drawer">
                  <div class="toolbar" style="justify-content:space-between;margin-bottom:6px">
                    <span class="badge badge-teal">${esc(t("ai.mod.method.title"))}</span>
                    ${activeMethodAi ? `<button class="btn btn-ghost btn-xs" type="button" data-action="ai-copy" data-module="method">${esc(t("ai.card.copy"))}</button>` : ""}
                  </div>
                  ${
                    methodAiBusy
                      ? `<div class="ai-loading-row"><span class="ai-spinner"></span><span>${esc(t("ai.card.running"))}</span></div>`
                      : global.UnpackAI
                      ? global.UnpackAI.renderSafeMarkdown(activeMethodAi.markdown)
                      : ""
                  }
                </div>`
              : ""
          }
          <div style="overflow:auto;flex:1">
            <table class="disasm-table"><tbody>${rows}</tbody></table>
          </div>
        `;
      } else {
        disasmContent = `<div class="panel-body" style="color:var(--text-secondary)">${esc(dis.note || t("inspector.no_insns"))}</div>`;
      }
    }

    const strCat = d.stringCategory || "";
    const stringsView = `
      <div class="panel" id="tourDexLayout">
        <div class="panel-head">
          <div class="panel-title">
            <span>${esc(t("inspector.strings.title"))}</span>
            <span class="badge badge-muted mono" id="dexStringsCountBadge">${(d.stringsHits || []).length}</span>
          </div>
          <div class="toolbar">
            <select class="select select-sm" id="dexStringCategory" aria-label="${esc(t("inspector.strings.col.cat"))}">
              <option value="" ${!strCat ? "selected" : ""}>${esc(t("inspector.strings.cat_all"))}</option>
              <option value="url" ${strCat === "url" ? "selected" : ""}>URL</option>
              <option value="ip" ${strCat === "ip" ? "selected" : ""}>IP</option>
              <option value="domain" ${strCat === "domain" ? "selected" : ""}>${esc(t("inspector.strings.cat_domain"))}</option>
              <option value="secret" ${strCat === "secret" ? "selected" : ""}>${esc(t("inspector.strings.cat_secret"))}</option>
              <option value="anti_analysis" ${strCat === "anti_analysis" ? "selected" : ""}>${esc(t("inspector.strings.cat_anti"))}</option>
              <option value="weak_crypto" ${strCat === "weak_crypto" ? "selected" : ""}>${esc(t("inspector.strings.cat_weak_crypto"))}</option>
              <option value="dynamic_loading" ${strCat === "dynamic_loading" ? "selected" : ""}>${esc(t("inspector.strings.cat_dyn_load"))}</option>
              <option value="plain" ${strCat === "plain" ? "selected" : ""}>${esc(t("inspector.strings.cat_plain"))}</option>
            </select>
            <div class="search-input-wrap" style="width:270px">
              <input type="search" class="input input-sm" id="dexStringsInput" data-primary-filter="1" placeholder="${esc(t("inspector.strings.ph"))}" value="${esc(d.stringsQuery)}">
              <span class="search-kbd-hint mono">/</span>
            </div>
            <button class="btn btn-primary btn-sm" type="button" data-action="search-strings">${esc(t("common.search"))}</button>
          </div>
        </div>
        <div class="panel-body-flush">
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th style="width:86px">${esc(t("inspector.strings.col.index"))}</th><th style="width:118px">${esc(t("inspector.strings.col.cat"))}</th><th>${esc(t("inspector.strings.col.val"))}</th><th class="num" style="width:76px">${esc(t("inspector.strings.col.len"))}</th><th class="num" style="width:56px">${esc(t("common.copy"))}</th></tr></thead>
              <tbody id="dexStringsTbody">${buildDexStringsRowsHtml(d.stringsHits, d.selectedDex)}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">${esc(t("inspector.title"))}</h1>
          <p class="view-subtitle">${esc(t("inspector.subtitle"))}</p>
        </div>
        <div class="view-actions">
          <select class="select select-sm mono" id="dexFileSelect" style="min-width:220px" aria-label="Select DEX file">
            ${dexOptions || `<option value="">${esc(t("inspector.no_dex"))}</option>`}
          </select>
          <button class="btn ${d.tab === "classes" ? "btn-primary" : "btn-subtle"} btn-sm" type="button" data-action="dex-tab" data-tab="classes">${esc(t("inspector.tab.classes"))}</button>
          <button class="btn ${d.tab === "strings" ? "btn-primary" : "btn-subtle"} btn-sm" type="button" data-action="dex-tab" data-tab="strings">${esc(t("inspector.tab.strings"))}</button>
        </div>
      </div>

      ${
        d.tab === "strings"
          ? stringsView
          : `
        <div class="dex-layout" id="tourDexLayout">
          <!-- Pane 1: Class Browser -->
          <div class="dex-pane">
            <div class="dex-pane-head">
              <div class="dex-pane-title">
                <span>${esc(t("inspector.pane.classes"))}</span>
                <span class="mono" id="dexClassCountMeta">${page ? `${classesList.length} / ${Number(page.total || 0)}` : "0"}</span>
              </div>
              <div class="search-input-wrap" style="width:100%">
                <input type="search" class="input input-sm" id="dexClassSearch" data-primary-filter="1" placeholder="${esc(t("inspector.filter_classes_ph"))}" value="${esc(d.query)}">
                <span class="search-kbd-hint mono">/</span>
              </div>
              <div class="toolbar">
                <select class="select select-sm" id="dexHealthFilter" style="flex:1" aria-label="Class health filter">
                  <option value="" ${!d.health ? "selected" : ""}>${esc(t("inspector.health.all"))}</option>
                  <option value="ok" ${d.health === "ok" ? "selected" : ""}>${esc(t("inspector.health.ok"))}</option>
                  <option value="nop" ${d.health === "nop" ? "selected" : ""}>${esc(t("inspector.health.nop"))}</option>
                  <option value="vmp" ${d.health === "vmp" ? "selected" : ""}>${esc(t("inspector.health.vmp"))}</option>
                </select>
                <button class="btn btn-subtle btn-xs" type="button" data-action="filter-classes">${esc(t("common.apply"))}</button>
              </div>
            </div>
            <div class="dex-pane-list" id="dexClassListHost">
              ${classItems}
            </div>
          </div>

          <!-- Pane 2: Method Browser -->
          <div class="dex-pane">
            <div class="dex-pane-head">
              <div class="dex-pane-title">
                <span>${esc(t("inspector.pane.methods"))}</span>
                <span class="mono" id="dexMethodCountMeta">${totalMethods}</span>
              </div>
              <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;min-width:0">
                ${
                  detail
                    ? UI.copyChip(detail.name, detail.name, t("vmp.density.col_class"))
                    : `<span class="mono" style="font-size:11px;color:var(--text-muted)">${esc(t("inspector.select_class"))}</span>`
                }
              </div>
              ${
                detail
                  ? `<input type="search" class="input input-sm" id="dexMethodSearch" placeholder="${esc(t("inspector.filter_methods_ph"))}" value="${esc(d.methodQuery || "")}">`
                  : ""
              }
            </div>
            <div class="dex-pane-list" id="dexMethodListHost">
              ${methodItems}
            </div>
          </div>

          <!-- Pane 3: Disassembly Preview -->
          <div class="dex-pane">
            <div class="dex-pane-head">
              <div class="dex-pane-title">
                <span>${esc(t("inspector.pane.disasm"))}</span>
                <span class="mono">${dis ? esc(t("inspector.insns_count", { count: Number((dis.instructions || []).length) })) : "—"}</span>
              </div>
            </div>
            ${disasmContent}
          </div>
        </div>
      `
      }
    `;
  }

  // =========================================================================
  // 4. Repair & Verify Lab Workspace
  // =========================================================================

  function renderRepairView() {
    const sample = Store.activeSample;
    if (!sample) return UI.requireSamplePrompt(t("nav.repair"));

    const vSum = Store.verifySummary;
    const rep = Store.repairResult;
    const cliCmd = `unpack verify "${sample.name}" && unpack repair "${sample.name}"`;

    const verifyRows =
      vSum && vSum.results
        ? vSum.results
            .map(
              (r) => `
                <tr>
                  <td class="mono" style="font-weight:600">${esc(r.file)}</td>
                  <td>${r.valid ? UI.badge(t("badge.valid"), "ok") : UI.badge(t("badge.issues"), "danger")}</td>
                  <td class="mono num">${Number(r.health_score || 0).toFixed(0)}/100</td>
                  <td class="mono num">${UI.fmtNum((r.stats || {}).class_count)}</td>
                  <td class="mono num">${UI.fmtNum((r.stats || {}).nop_only_methods)}</td>
                  <td class="mono num">${Math.round((Number((r.stats || {}).code_coverage) || 0) * 100)}%</td>
                  <td style="font-size:12px;color:var(--text-secondary)">${esc((r.issues || []).join("; ") || t("repair.clean_header"))}</td>
                </tr>
              `
            )
            .join("")
        : "";

    const diffCards =
      rep && rep.diffs
        ? rep.diffs
            .map((d) => {
              const b = d.before || {};
              const a = d.after || {};
              const delta = Number(d.health_delta || 0);
              const deltaTone = delta > 0 ? "ok" : delta < 0 ? "danger" : "muted";
              const actions = ((d.repair || {}).actions || []).join(" · ");
              const beforeStatus = b.valid ? t("badge.valid") : `${(b.issues || []).length}`;
              return `
                <div class="diff-card">
                  <div class="diff-head">
                    <div class="toolbar">
                      <span class="mono" style="font-weight:700">${esc(d.file)}</span>
                      ${a.valid ? UI.badge(t("repair.diff.after_valid"), "ok") : UI.badge(t("repair.diff.after_warn"), "warn")}
                      ${UI.badge(`HEALTH ${delta >= 0 ? "+" : ""}${delta}`, deltaTone)}
                    </div>
                    <div class="mono" style="font-size:11.5px;color:var(--text-secondary)">${esc(actions)}</div>
                  </div>
                  <div class="diff-cols">
                    <div class="diff-box">
                      <h4>${esc(t("repair.diff.before", { status: beforeStatus }))}</h4>
                      <ul class="issue-list">
                        ${
                          (b.issues || []).length
                            ? b.issues.map((x) => `<li>${UI.badge("OLD", "danger")}<span>${esc(x)}</span></li>`).join("")
                            : `<li style="color:var(--ok)">${esc(t("repair.diff.before_clean"))}</li>`
                        }
                      </ul>
                    </div>
                    <div class="diff-box">
                      <h4>${esc(t("repair.diff.after", { resolved: (d.resolved_issues || []).length, remaining: (d.remaining_issues || []).length }))}</h4>
                      <ul class="issue-list">
                        ${(d.resolved_issues || []).map((x) => `<li>${UI.badge("FIXED", "ok")}<span>${esc(x)}</span></li>`).join("")}
                        ${(d.remaining_issues || []).map((x) => `<li>${UI.badge("OPEN", "warn")}<span>${esc(x)}</span></li>`).join("")}
                        ${
                          !(d.resolved_issues || []).length && !(d.remaining_issues || []).length
                            ? `<li style="color:var(--ok)">${esc(t("repair.diff.after_clean"))}</li>`
                            : ""
                        }
                      </ul>
                    </div>
                  </div>
                </div>
              `;
            })
            .join("")
        : "";

    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">${esc(t("repair.title"))}</h1>
          <p class="view-subtitle">${esc(t("repair.subtitle"))}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-subtle btn-sm" type="button" data-action="run-verify" ${Store.busy.verify ? "disabled" : ""}>${esc(Store.busy.verify ? t("repair.btn_verifying") : t("repair.btn_verify"))}</button>
          <button class="btn btn-primary btn-sm" type="button" data-action="run-repair" ${Store.busy.repair ? "disabled" : ""}>${esc(Store.busy.repair ? t("repair.btn_repairing") : t("repair.btn_repair"))}</button>
          ${
            rep && rep.artifact
              ? `<a class="btn btn-subtle btn-sm" href="${safeUrl(rep.artifact.download_url)}">${esc(t("repair.btn_download"))}</a>`
              : ""
          }
        </div>
      </div>

      ${UI.errorBanner(Store.errors.repair, "run-repair")}
      ${UI.cliCommandBar(cliCmd, "CLI")}

      ${
        vSum
          ? `
        <div class="kpi-strip">
          ${UI.kpi(t("repair.kpi.eval"), vSum.total)}
          ${UI.kpi(t("repair.kpi.valid"), vSum.valid_count, "", "ok")}
          ${UI.kpi(t("repair.kpi.issues"), vSum.invalid_count, "", vSum.invalid_count ? "danger" : "ok")}
          ${UI.kpi(t("repair.kpi.health"), `${vSum.avg_health}/100`)}
        </div>
        <div class="panel">
          <div class="panel-head"><div class="panel-title">${esc(t("repair.matrix.title"))}</div></div>
          <div class="panel-body-flush">
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>DEX</th><th>${esc(t("common.status"))}</th><th class="num">${esc(t("repair.matrix.health"))}</th><th class="num">${esc(t("repair.matrix.classes"))}</th><th class="num">NOP</th><th class="num">${esc(t("repair.matrix.coverage"))}</th><th>${esc(t("repair.matrix.diag"))}</th></tr></thead>
                <tbody>${verifyRows}</tbody>
              </table>
            </div>
          </div>
        </div>
      `
          : Store.busy.verify
          ? UI.skeletonPanel(3)
          : ""
      }

      ${
        diffCards
          ? `<div style="margin-bottom:10px;display:flex;align-items:center;justify-content:space-between">
              <h2 style="font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--text-secondary)">${esc(t("repair.diff.title"))}</h2>
              ${UI.badge(t("repair.diff.resolved_badge", { count: Number(rep.resolved_issues_total || 0) }), "ok")}
            </div>${diffCards}`
          : Store.busy.repair
          ? UI.skeletonPanel(4)
          : !vSum
          ? UI.emptyState(
              t("repair.empty.title"),
              t("repair.empty.desc"),
              `<div class="toolbar" style="justify-content:center">
                <button class="btn btn-subtle" type="button" data-action="run-verify">${esc(t("repair.btn_verify"))}</button>
                <button class="btn btn-primary" type="button" data-action="run-repair">${esc(t("repair.btn_repair"))}</button>
              </div>`
            )
          : ""
      }
    `;
  }

  // =========================================================================
  // 5. VMP, Native & Xref/IOC Analysis Studio
  // =========================================================================

  function buildVmpStubRowsHtml(filteredStubs, fileAvailable) {
    if (!filteredStubs.length) {
      return `<tr><td colspan="4" style="color:var(--text-muted)">${esc(t("vmp.stubs.empty"))}</td></tr>`;
    }
    return filteredStubs
      .slice(0, 150)
      .map((m) => {
        const dexName = m.dex || "classes.dex";
        const cls = m.class_name || m.class || "";
        const meth = m.method_name || m.method || "";
        const units = Number(m.insns_size || 0);
        const methCell = fileAvailable
          ? `<button class="jump-link-btn" type="button" data-action="jump-disasm" data-dex="${esc(dexName)}" data-class="${esc(cls)}" data-method="${esc(meth)}" title="${esc(t("vmp.jump_disasm"))}">${esc(meth)} →</button>`
          : `<span class="mono">${esc(meth)}</span>`;
        return `<tr><td class="mono">${esc(dexName)}</td><td class="mono">${esc(cls)}</td><td>${methCell}</td><td class="mono num">${units}</td></tr>`;
      })
      .join("");
  }

  function collectAllXrefIocLines(xref) {
    if (!xref || !xref.iocs) return [];
    const lines = [];
    ["secrets", "urls", "ips", "domains", "anti_analysis", "weak_crypto"].forEach((k) => {
      ((xref.iocs || {})[k] || []).forEach((raw) => {
        const it = formatIocItem(raw);
        if (it.value) lines.push(`[${k.toUpperCase()}] ${it.value}`);
      });
    });
    return lines;
  }

  function buildXrefBodyHtml(xref, fileAvailable) {
    const q = String(Store.xrefSearch || "").trim().toLowerCase();
    const cat = Store.xrefCategory || "all";
    const dexName = xref.dex_name || "classes.dex";

    const iocsObj = xref.iocs || {};
    const iocRowsData = [];
    [
      { key: "secrets", badge: "SECRET", tone: "danger" },
      { key: "urls", badge: "URL", tone: "warn" },
      { key: "ips", badge: "IP", tone: "accent" },
      { key: "domains", badge: "DOMAIN", tone: "teal" },
      { key: "anti_analysis", badge: "ANTI-ANALYSIS", tone: "danger" },
      { key: "weak_crypto", badge: "WEAK-CRYPTO", tone: "warn" },
    ].forEach((grp) => {
      if (cat !== "all" && cat !== grp.key) return;
      (iocsObj[grp.key] || []).forEach((raw) => {
        const it = formatIocItem(raw);
        if (!it.value) return;
        if (q && !`${grp.badge} ${it.value}`.toLowerCase().includes(q)) return;
        iocRowsData.push({ ...it, badge: grp.badge, tone: grp.tone });
      });
    });

    const reflList =
      cat === "all" || cat === "reflection"
        ? (xref.reflection_calls || []).filter((r) => {
            if (!q) return true;
            const c = r.caller || {};
            return `${c.class || ""} ${c.method || ""} ${r.target || ""}`.toLowerCase().includes(q);
          })
        : [];

    const apiRowsData = [];
    if (cat === "all" || cat === "apis") {
      const sa = xref.sensitive_apis || {};
      if (Array.isArray(sa)) {
        sa.forEach((entry) => {
          const target = entry.target || String(entry);
          if (!q || target.toLowerCase().includes(q)) {
            apiRowsData.push({ category: "api", target, count: Number(entry.caller_count || 1) });
          }
        });
      } else {
        Object.entries(sa).forEach(([apiCat, arr]) => {
          (Array.isArray(arr) ? arr : []).forEach((entry) => {
            const target = entry.target || "";
            if (!q || `${apiCat} ${target}`.toLowerCase().includes(q)) {
              apiRowsData.push({ category: apiCat, target, count: Number(entry.caller_count || 1) });
            }
          });
        });
      }
    }

    const showIocs = ["all", "secrets", "urls", "ips", "domains", "anti_analysis", "weak_crypto"].includes(cat);
    const showRefl = cat === "all" || cat === "reflection";
    const showApis = cat === "all" || cat === "apis";

    const iocPanel = showIocs
      ? `
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">${esc(t("vmp.xref.ioc_title"))} ${UI.badge(String(iocRowsData.length), iocRowsData.length ? "warn" : "muted")}</div>
            ${
              iocRowsData.length
                ? `<button class="btn btn-subtle btn-xs" type="button" data-action="copy-all-iocs">⧉ ${esc(t("vmp.xref.copy_all_iocs"))}</button>`
                : ""
            }
          </div>
          <div class="panel-body-flush">
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th style="width:170px">${esc(t("common.type"))}</th><th>IOC</th><th class="num" style="width:82px">${esc(t("vmp.dispatchers.col_calls"))}</th><th class="num" style="width:56px">${esc(t("common.copy"))}</th></tr></thead>
                <tbody>
                  ${
                    iocRowsData.length
                      ? iocRowsData
                          .slice(0, 120)
                          .map(
                            (it) => `
                          <tr>
                            <td>
                              <div class="toolbar" style="gap:4px">
                                ${UI.badge(it.badge, it.tone)}
                                ${it.subcategory ? UI.badge(it.subcategory, "muted") : ""}
                                ${it.severity && it.severity !== "info" ? UI.severityBadge(it.severity) : ""}
                              </div>
                            </td>
                            <td class="mono" style="word-break:break-all">${esc(it.value)}</td>
                            <td class="mono num">${it.count !== null ? it.count : "—"}</td>
                            <td class="num"><button class="btn btn-ghost btn-xs" type="button" data-action="copy-text" data-copy="${esc(it.value)}" data-copy-label="IOC">⧉</button></td>
                          </tr>
                        `
                          )
                          .join("")
                      : `<tr><td colspan="4" style="color:var(--text-muted)">${esc(t("vmp.xref.none"))}</td></tr>`
                  }
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `
      : "";

    const reflPanel = showRefl
      ? `
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">${esc(t("vmp.xref.refl_title"))} ${UI.badge(String(reflList.length), reflList.length ? "warn" : "muted")}</div>
          </div>
          <div class="panel-body-flush">
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>${esc(t("vmp.xref.col_caller"))}</th><th>${esc(t("vmp.xref.col_sink"))}</th></tr></thead>
                <tbody>
                  ${
                    reflList.length
                      ? reflList
                          .slice(0, 100)
                          .map((r) => {
                            const cCls = (r.caller || {}).class || "";
                            const cMeth = (r.caller || {}).method || "";
                            const callerLabel = `${cCls}→${cMeth}`;
                            const callerHtml =
                              fileAvailable && cCls && cMeth
                                ? `<button class="jump-link-btn" type="button" data-action="jump-disasm" data-dex="${esc(dexName)}" data-class="${esc(cCls)}" data-method="${esc(cMeth)}">${esc(callerLabel)} →</button>`
                                : `<span class="mono">${esc(callerLabel)}</span>`;
                            return `<tr><td>${callerHtml}</td><td class="mono" style="color:var(--warn)">${esc(r.target)}</td></tr>`;
                          })
                          .join("")
                      : `<tr><td colspan="2" style="color:var(--text-muted)">${esc(t("vmp.xref.refl_empty"))}</td></tr>`
                  }
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `
      : "";

    const apiPanel = showApis
      ? `
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">${esc(t("vmp.xref.apis_title"))} ${UI.badge(String(apiRowsData.length), "accent")}</div>
          </div>
          <div class="panel-body-flush">
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th style="width:128px">${esc(t("inspector.strings.col.cat"))}</th><th>API</th><th class="num" style="width:90px">${esc(t("vmp.dispatchers.col_calls"))}</th></tr></thead>
                <tbody>
                  ${
                    apiRowsData.length
                      ? apiRowsData
                          .slice(0, 100)
                          .map(
                            (a) =>
                              `<tr><td>${UI.badge(String(a.category || "api").toUpperCase(), a.category === "exec" || a.category === "dynamic_load" ? "danger" : "teal")}</td><td class="mono" style="word-break:break-all">${esc(a.target)}</td><td class="mono num">${a.count}</td></tr>`
                          )
                          .join("")
                      : `<tr><td colspan="3" style="color:var(--text-muted)">${esc(t("vmp.xref.none"))}</td></tr>`
                  }
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `
      : "";

    if (cat === "all") {
      return `${iocPanel}<div class="grid-2">${reflPanel}${apiPanel}</div>`;
    }
    return `${iocPanel}${reflPanel}${apiPanel}`;
  }

  function renderVmpView() {
    const sample = Store.activeSample;
    if (!sample) return UI.requireSamplePrompt(t("nav.vmp"));

    const vmp = sample.vmp_result;
    const insp = sample.inspect_result;
    const xref = sample.xref_result;
    const tab = Store.vmpTab || "stubs";
    const fileOk = sample.file_available !== false;

    const totalM = Number((vmp && vmp.total_methods) || 0);
    const normPct = totalM ? Math.round((Number(vmp.normal_count || 0) / totalM) * 100) : 0;
    const nopPct = totalM ? Math.round((Number(vmp.nop_count || 0) / totalM) * 100) : 0;
    const vmpPct = totalM ? Math.max(vmp.vmp_count ? 1 : 0, Math.round((Number(vmp.vmp_count || 0) / totalM) * 100)) : 0;

    const searchQ = (Store.vmpSearch || "").trim().toLowerCase();
    const filteredStubs = ((vmp && vmp.vmp_methods) || []).filter((m) => {
      const cls = m.class_name || m.class || "";
      const meth = m.method_name || m.method || "";
      return !searchQ || `${cls} ${meth} ${m.dex || ""}`.toLowerCase().includes(searchQ);
    });

    const nativeLibs = (insp && insp.native_libs) || [];
    const getLibIndicators = (n) => {
      const merged = [
        ...(n.security_indicators || []),
        ...(n.vmp_indicators || []),
        ...(n.dex2c_indicators || []),
        ...(n.anti_debug_indicators || []),
        ...(n.crypto_indicators || []),
        ...(n.risk_flags || []),
      ];
      if (n.is_security_related && !merged.length) merged.push("security-lib");
      return Array.from(new Set(merged));
    };
    const secLibCount = nativeLibs.filter((n) => n.is_security_related || getLibIndicators(n).length > 0).length;

    const sensitiveCount = (x) => {
      const sa = x && x.sensitive_apis;
      if (!sa) return 0;
      if (Array.isArray(sa)) return sa.length;
      return Object.values(sa).reduce((acc, arr) => acc + (Array.isArray(arr) ? arr.length : 0), 0);
    };

    const cliCmd =
      tab === "xref"
        ? `unpack xref "${sample.name}" && unpack ioc "${sample.name}"`
        : `unpack vmp "${sample.name}"`;

    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">${esc(t("vmp.title"))}</h1>
          <p class="view-subtitle">${esc(t("vmp.subtitle"))}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-primary btn-sm" type="button" data-action="run-vmp" ${Store.busy.vmp ? "disabled" : ""}>${esc(Store.busy.vmp ? t("vmp.btn_vmp_busy") : t("vmp.btn_vmp"))}</button>
          <button class="btn btn-subtle btn-sm" type="button" data-action="run-xref" ${Store.busy.xref ? "disabled" : ""}>${esc(Store.busy.xref ? t("vmp.btn_xref_busy") : t("vmp.btn_xref"))}</button>
        </div>
      </div>

      ${UI.errorBanner(Store.errors.vmp, tab === "xref" ? "run-xref" : "run-vmp")}
      ${UI.cliCommandBar(cliCmd, "CLI")}

      ${
        vmp
          ? `
        <div class="kpi-strip">
          ${UI.kpi(t("vmp.kpi.methods"), UI.fmtNum(vmp.total_methods), t("vmp.kpi.dex_sub", { count: Number(vmp.dex_analyzed || 1) }))}
          ${UI.kpi(t("vmp.kpi.normal"), UI.fmtNum(vmp.normal_count), `${normPct}%`, "ok")}
          ${UI.kpi(t("vmp.kpi.nop"), UI.fmtNum(vmp.nop_count), `${nopPct}%`, vmp.nop_count ? "warn" : "ok")}
          ${UI.kpi(t("vmp.kpi.stubs"), UI.fmtNum(vmp.vmp_count), `${(Number(vmp.vmp_ratio || 0) * 100).toFixed(2)}%`, vmp.vmp_count ? "danger" : "ok")}
          ${UI.kpi(t("vmp.kpi.risk"), `${Number(vmp.risk_score || 0)}/100`, String(vmp.verdict || "clean").toUpperCase(), Number(vmp.risk_score || 0) >= 50 ? "danger" : "ok")}
        </div>

        <div class="panel">
          <div class="panel-body">
            <div style="display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:6px">
              <span>${esc(t("vmp.dist.title"))}</span>
              <span class="mono" style="color:var(--text-secondary)">${esc(t("vmp.kpi.normal"))} ${normPct}% &middot; NOP ${nopPct}% &middot; VMP ${vmpPct}%</span>
            </div>
            <div class="bar-track" style="height:10px">
              <div class="bar-seg ok" style="width:${normPct}%"></div>
              <div class="bar-seg warn" style="width:${nopPct}%"></div>
              <div class="bar-seg danger" style="width:${vmpPct}%"></div>
            </div>
          </div>
        </div>
      `
          : ""
      }

      <div class="tabs">
        <button class="tab-btn ${tab === "stubs" ? "active" : ""}" type="button" data-action="vmp-tab" data-tab="stubs">${esc(t("vmp.tab.stubs"))}</button>
        <button class="tab-btn ${tab === "native" ? "active" : ""}" type="button" data-action="vmp-tab" data-tab="native">${esc(t("vmp.tab.native", { count: nativeLibs.length }))}</button>
        <button class="tab-btn ${tab === "xref" ? "active" : ""}" type="button" data-action="vmp-tab" data-tab="xref">${esc(t("vmp.tab.xref"))}</button>
      </div>

      ${global.UnpackAI ? global.UnpackAI.renderEmbeddedCard("vmp_native", { compact: true }) : ""}

      ${
        tab === "stubs"
          ? vmp
            ? `
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head"><div class="panel-title">${esc(t("vmp.dispatchers.title"))}</div></div>
              <div class="panel-body-flush">
                <table class="data-table">
                  <thead><tr><th>${esc(t("vmp.dispatchers.col_target"))}</th><th class="num">${esc(t("vmp.dispatchers.col_calls"))}</th></tr></thead>
                  <tbody>
                    ${
                      (vmp.dispatchers || []).length
                        ? vmp.dispatchers
                            .map(
                              (d) =>
                                `<tr><td class="mono">${UI.copyChip(d.dispatcher || d.target, d.dispatcher || d.target, "Dispatcher")}</td><td class="mono num">${Number(d.stub_count ?? d.call_count ?? 0)}</td></tr>`
                            )
                            .join("")
                        : `<tr><td colspan="2" style="color:var(--text-muted)">${esc(t("vmp.dispatchers.empty"))}</td></tr>`
                    }
                  </tbody>
                </table>
              </div>
            </div>
            <div class="panel">
              <div class="panel-head"><div class="panel-title">${esc(t("vmp.density.title"))}</div></div>
              <div class="panel-body-flush">
                <table class="data-table">
                  <thead><tr><th>${esc(t("vmp.density.col_class"))}</th><th class="num">${esc(t("vmp.density.col_stubs"))}</th></tr></thead>
                  <tbody>
                    ${
                      (vmp.class_density || []).length
                        ? vmp.class_density
                            .map(
                              (c) =>
                                `<tr><td class="mono">${esc(c.class_name || c.class)}</td><td class="mono num">${Number(c.vmp_count ?? c.vmp_methods ?? 0)}</td></tr>`
                            )
                            .join("")
                        : `<tr><td colspan="2" style="color:var(--text-muted)">${esc(t("vmp.density.empty"))}</td></tr>`
                    }
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <div class="panel-title" id="vmpStubsTitle">${esc(t("vmp.stubs.title", { count: filteredStubs.length }))}</div>
              <div class="search-input-wrap" style="width:240px">
                <input type="search" class="input input-sm" id="vmpSearchInput" data-primary-filter="1" placeholder="${esc(t("vmp.stubs.ph"))}" value="${esc(Store.vmpSearch)}">
                <span class="search-kbd-hint mono">/</span>
              </div>
            </div>
            <div class="panel-body-flush">
              <div class="table-wrap">
                <table class="data-table">
                  <thead><tr><th>DEX</th><th>${esc(t("vmp.density.col_class"))}</th><th>${esc(t("vmp.stubs.col_method"))}</th><th class="num">${esc(t("vmp.stubs.col_units"))}</th></tr></thead>
                  <tbody id="vmpStubsTbody">${buildVmpStubRowsHtml(filteredStubs, fileOk)}</tbody>
                </table>
              </div>
            </div>
          </div>
        `
            : Store.busy.vmp
            ? UI.skeletonPanel(4)
            : UI.emptyState(
                t("vmp.empty.title"),
                t("vmp.empty.desc"),
                `<button class="btn btn-primary" type="button" data-action="run-vmp">${esc(t("vmp.btn_vmp"))}</button>`
              )
          : tab === "native"
          ? `
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">${esc(t("vmp.native.title"))}</div>
            ${UI.badge(t("vmp.native.sec_badge", { count: secLibCount }), secLibCount ? "warn" : "muted")}
          </div>
          <div class="panel-body-flush">
            ${
              nativeLibs.length
                ? `<div class="table-wrap"><table class="data-table">
                    <thead><tr><th>${esc(t("vmp.native.col_lib"))}</th><th>ABI</th><th>${esc(t("vmp.native.col_arch"))}</th><th>${esc(t("vmp.native.col_mit"))}</th><th class="num">${esc(t("common.size"))}</th><th>${esc(t("vmp.native.col_ind"))}</th></tr></thead>
                    <tbody>
                      ${nativeLibs
                        .map((n) => {
                          const isPie = n.is_pie ?? n.pie;
                          const inds = getLibIndicators(n);
                          const mits = [
                            isPie ? UI.badge("PIE", "ok") : "",
                            n.has_nx ? UI.badge("NX", "ok") : "",
                            n.relro && n.relro !== "none" ? UI.badge(`RELRO:${n.relro}`, n.relro === "full" ? "ok" : "warn") : "",
                            n.has_canary ? UI.badge("CANARY", "ok") : "",
                          ].filter(Boolean);
                          const archText = [n.elf_class, n.arch || (n.bits ? `${Number(n.bits)}b` : "")].filter(Boolean).join(" ") || "—";
                          return `<tr>
                            <td>${UI.copyChip(n.name, n.name, "ELF")}</td>
                            <td class="mono">${esc(n.abi)}</td>
                            <td class="mono">${esc(archText)}</td>
                            <td>${mits.length ? mits.join(" ") : UI.badge("—", "muted")}</td>
                            <td class="mono num">${esc(UI.fmtBytes(n.size_bytes))}</td>
                            <td>${inds.length ? inds.slice(0, 6).map((k) => UI.badge(k, "warn")).join(" ") : UI.badge("standard", "muted")}</td>
                          </tr>`;
                        })
                        .join("")}
                    </tbody>
                  </table></div>`
                : `<div class="panel-body" style="color:var(--text-secondary)">${esc(t("vmp.native.empty"))}</div>`
            }
          </div>
        </div>
      `
          : xref
          ? `
        <div class="kpi-strip">
          ${UI.kpi(t("vmp.xref.kpi_strings"), UI.fmtNum((xref.counts || {}).strings))}
          ${UI.kpi(t("vmp.xref.kpi_methods"), UI.fmtNum((xref.counts || {}).method_calls ?? (xref.counts || {}).method_targets))}
          ${UI.kpi(t("vmp.xref.kpi_refl"), UI.fmtNum((xref.counts || {}).reflection_calls), "", (xref.counts || {}).reflection_calls ? "warn" : "ok")}
          ${UI.kpi(t("vmp.xref.kpi_apis"), UI.fmtNum(sensitiveCount(xref)))}
        </div>

        <div class="panel">
          <div class="panel-body" style="padding:10px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
            <div class="toolbar">
              ${[
                { id: "all", label: t("samples.local.all") },
                ...(((xref.iocs || {}).secrets || []).length
                  ? [{ id: "secrets", label: `${t("inspector.strings.cat_secret")} (${((xref.iocs || {}).secrets || []).length})` }]
                  : []),
                { id: "urls", label: `URL (${((xref.iocs || {}).urls || []).length})` },
                { id: "ips", label: `IP (${((xref.iocs || {}).ips || []).length})` },
                ...(((xref.iocs || {}).domains || []).length
                  ? [{ id: "domains", label: `${t("inspector.strings.cat_domain")} (${((xref.iocs || {}).domains || []).length})` }]
                  : []),
                { id: "anti_analysis", label: `${t("inspector.strings.cat_anti")} (${((xref.iocs || {}).anti_analysis || []).length})` },
                ...(((xref.iocs || {}).weak_crypto || []).length
                  ? [{ id: "weak_crypto", label: `${t("inspector.strings.cat_weak_crypto")} (${((xref.iocs || {}).weak_crypto || []).length})` }]
                  : []),
                { id: "reflection", label: `${t("vmp.xref.kpi_refl")} (${(xref.reflection_calls || []).length})` },
                { id: "apis", label: `${t("vmp.xref.kpi_apis")} (${sensitiveCount(xref)})` },
              ]
                .map(
                  (c) =>
                    `<button class="btn ${(Store.xrefCategory || "all") === c.id ? "btn-primary" : "btn-subtle"} btn-xs" type="button" data-action="xref-cat" data-cat="${esc(c.id)}">${esc(c.label)}</button>`
                )
                .join("")}
            </div>
            <div class="search-input-wrap" style="width:260px">
              <input type="search" class="input input-sm" id="xrefSearchInput" data-primary-filter="1" placeholder="${esc(t("vmp.xref.filter_ph"))}" value="${esc(Store.xrefSearch || "")}">
              <span class="search-kbd-hint mono">/</span>
            </div>
          </div>
        </div>

        <div id="xrefResultsHost">
          ${buildXrefBodyHtml(xref, fileOk)}
        </div>
      `
          : Store.busy.xref
          ? UI.skeletonPanel(4)
          : UI.emptyState(
              t("vmp.xref.empty_title"),
              t("vmp.xref.empty_desc"),
              `<button class="btn btn-primary" type="button" data-action="run-xref">${esc(t("vmp.btn_xref"))}</button>`
            )
      }
    `;
  }

  // =========================================================================
  // 6. Deep Pipeline Studio (Delegated to pipeline.js)
  // =========================================================================

  function renderPipelineView() {
    if (global.UnpackPipeline) {
      return global.UnpackPipeline.renderWorkspace();
    }
    return UI.requireSamplePrompt(t("nav.pipeline"));
  }

  // =========================================================================
  // 7. Commercial Reports & Artifact Export Center
  // =========================================================================

  function renderReportsView() {
    const sample = Store.activeSample;
    if (!sample) return UI.requireSamplePrompt(t("nav.reports"));

    const fmt = Store.reportFormat || "html";
    const artifacts = sample.artifacts || [];
    const lang = global.UnpackI18n ? global.UnpackI18n.getLang() : "en";
    const langLabel = lang === "zh" ? "中文 (ZH)" : "English (EN)";
    const cliCmd = `unpack report "${sample.name}" --format ${fmt} --lang ${lang}`;

    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">${esc(t("reports.title"))}</h1>
          <p class="view-subtitle">${esc(t("reports.subtitle"))}</p>
        </div>
        <div class="view-actions">
          <a class="btn btn-primary btn-sm" href="${safeUrl(global.UnpackAPI.reportUrl(sample.id, "html", true, lang))}">${esc(t("reports.dl_html"))}</a>
          <a class="btn btn-subtle btn-sm" href="${safeUrl(global.UnpackAPI.reportUrl(sample.id, "markdown", true, lang))}">${esc(t("reports.dl_md"))}</a>
          <a class="btn btn-subtle btn-sm" href="${safeUrl(global.UnpackAPI.reportUrl(sample.id, "sarif", true, lang))}">${esc(t("reports.dl_sarif"))}</a>
          <a class="btn btn-subtle btn-sm" href="${safeUrl(global.UnpackAPI.reportUrl(sample.id, "json", true, lang))}">${esc(t("reports.dl_json"))}</a>
        </div>
      </div>

      ${UI.cliCommandBar(cliCmd, "CLI")}

      <div id="tourReportsPanel">
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">
              <span>${esc(t("reports.preview.title"))}</span>
              ${UI.badge(t("reports.preview.lang_badge", { lang: langLabel }), "accent")}
            </div>
            <div class="toolbar">
              ${["html", "markdown", "sarif", "json"]
                .map(
                  (f) =>
                    `<button class="btn ${fmt === f ? "btn-primary" : "btn-subtle"} btn-xs" type="button" data-action="preview-report" data-format="${esc(f)}">${esc(f.toUpperCase())}</button>`
                )
                .join("")}
            </div>
          </div>
          <div class="panel-body">
            ${
              fmt === "html"
                ? Store.reportPreviewHtml
                  ? `<iframe class="report-frame" sandbox="" id="reportPreviewFrame" title="Audit Report Preview"></iframe>`
                  : `<div style="color:var(--text-secondary)">${esc(t("reports.preview.loading_html"))}</div>`
                : `<pre class="mono" style="background:var(--bg-inset);border:1px solid var(--border);border-radius:6px;padding:14px;max-height:540px;overflow:auto;font-size:12px;white-space:pre-wrap">${esc(Store.reportPreviewText || t("reports.preview.loading_text"))}</pre>`
            }
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">${esc(t("reports.artifacts.title", { count: artifacts.length }))}</div>
          </div>
          <div class="panel-body-flush">
            ${
              artifacts.length
                ? `<table class="data-table">
                    <thead><tr><th>${esc(t("reports.artifacts.filename"))}</th><th>${esc(t("common.type"))}</th><th class="num">${esc(t("common.size"))}</th><th class="num">${esc(t("common.download"))}</th></tr></thead>
                    <tbody>
                      ${artifacts
                        .map(
                          (a) =>
                            `<tr><td class="mono">${esc(a.name)}</td><td>${UI.badge(a.kind, "accent")}</td><td class="mono num">${esc(UI.fmtBytes(a.size_bytes))}</td><td class="num"><a class="btn btn-subtle btn-xs" href="${safeUrl(a.download_url)}">${esc(t("common.download"))}</a></td></tr>`
                        )
                        .join("")}
                    </tbody>
                  </table>`
                : `<div class="panel-body" style="color:var(--text-secondary)">${esc(t("reports.artifacts.empty"))}</div>`
            }
          </div>
        </div>
      </div>
    `;
  }

  // =========================================================================
  // Task Drawer, Doctor & Keyboard Shortcuts Modals
  // =========================================================================

  function jobStatusTone(status) {
    const s = String(status || "").toLowerCase();
    if (s === "done") return "ok";
    if (s === "failed") return "danger";
    if (s === "cancelled") return "warn";
    return "accent";
  }

  function renderTaskDrawer() {
    const body = document.getElementById("taskDrawerBody");
    const liveBadge = document.getElementById("drawerLiveBadge");
    if (!body) return;

    const job = Store.activeJob;
    const runningCount = Store.jobs.filter((j) => j.status === "running").length;
    if (liveBadge) {
      liveBadge.textContent = runningCount ? t("drawer.running", { count: runningCount }) : t("drawer.idle");
      liveBadge.className = `badge mono ${runningCount ? "badge-accent" : "badge-muted"}`;
    }

    const activeSection = job
      ? `
        <div class="panel" style="margin-bottom:0">
          <div class="panel-head">
            <div class="panel-title">${esc(t("drawer.active_job", { id: job.id }))}</div>
            <div class="toolbar">
              ${UI.badge(String(job.status || "").toUpperCase(), jobStatusTone(job.status))}
              ${job.status === "running" ? `<button class="btn btn-danger btn-xs" type="button" data-action="cancel-job" data-id="${esc(job.id)}">${esc(t("common.cancel"))}</button>` : ""}
            </div>
          </div>
          <div class="panel-body">
            <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:6px">
              <span class="mono">${esc(job.apk)}</span>
              <span class="mono" style="color:var(--accent)">${esc(job.phase)} (${Number(job.progress || 0)}%)</span>
            </div>
            <div class="bar-track" style="margin-bottom:10px">
              <div class="bar-seg ${jobStatusTone(job.status)}" style="width:${Math.max(0, Math.min(100, Number(job.progress || 0)))}%"></div>
            </div>
            ${job.error ? `<div style="color:var(--danger);font-size:12px;margin-bottom:8px">${esc(job.error)}</div>` : ""}
            <div class="log-console" id="jobLogConsole">
              ${
                (job.logs || []).length
                  ? job.logs
                      .map((l) => {
                        const lvl = ["error", "warn", "info"].includes(l.level) ? l.level : "info";
                        return `<div class="log-line"><span class="log-ts">${esc((l.ts || "").slice(11, 19))}</span><span class="log-lvl-${lvl}">[${esc(l.phase || "")}] ${esc(l.message)}</span></div>`;
                      })
                      .join("")
                  : `<div style="color:var(--text-muted)">${esc(t("drawer.waiting_sse"))}</div>`
              }
            </div>
            ${
              (job.artifacts || []).length
                ? `<div class="toolbar" style="margin-top:10px">${job.artifacts
                    .map((a) => `<a class="btn btn-subtle btn-xs" href="${safeUrl(a.download_url)}">${esc(t("common.download"))} ${esc(a.name)}</a>`)
                    .join("")}</div>`
                : ""
            }
          </div>
        </div>
      `
      : "";

    const historyRows = (Store.jobs || [])
      .map(
        (j) => `
          <div style="display:flex;align-items:center;gap:4px">
            <button class="list-row-btn ${job && job.id === j.id ? "active" : ""}" style="flex:1" type="button" data-action="inspect-job" data-id="${esc(j.id)}">
              <div class="list-row-main">
                <span class="mono">${esc(j.apk)}</span>
                <span class="list-row-sub mono">#${esc(j.id)} &middot; ${esc(j.phase)} &middot; ${esc((j.created_at || "").slice(11, 19))}</span>
              </div>
              ${UI.badge(String(j.status || "").toUpperCase(), jobStatusTone(j.status))}
            </button>
            ${
              j.status !== "running"
                ? `<button class="btn btn-ghost btn-xs" type="button" data-action="delete-job" data-id="${esc(j.id)}" title="${esc(t("drawer.delete_job"))}">✕</button>`
                : ""
            }
          </div>
        `
      )
      .join("");

    body.innerHTML = `
      ${activeSection}
      <div class="panel" style="margin-bottom:0">
        <div class="panel-head"><div class="panel-title">${esc(t("drawer.history", { count: Store.jobs.length }))}</div></div>
        <div class="panel-body" style="padding:6px">
          ${historyRows || `<div style="padding:12px;color:var(--text-muted);font-size:12px">${esc(t("drawer.empty"))}</div>`}
        </div>
      </div>
    `;

    const consoleEl = document.getElementById("jobLogConsole");
    if (consoleEl) consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function renderDoctorModalHtml(doc) {
    if (!doc) return `<div style="color:var(--text-secondary)">${esc(t("doctor.loading"))}</div>`;
    const checkRows = (doc.checks || [])
      .map(
        (c) => `
          <tr>
            <td style="font-weight:600">${esc(c.name)}</td>
            <td>${UI.badge(String(c.status || "").toUpperCase(), c.status === "pass" ? "ok" : c.status === "fail" ? "danger" : "warn")}</td>
            <td class="mono" style="font-size:11.5px">${esc(c.summary || c.detail || c.version || "—")}</td>
            <td class="mono" style="font-size:11px;color:var(--text-muted)">${esc(c.remediation || c.hint || "—")}</td>
          </tr>
        `
      )
      .join("");

    const engRows = (doc.engines || [])
      .map(
        (e) => `
          <tr>
            <td class="mono" style="font-weight:600">${esc(e.name)}</td>
            <td>${e.available ? UI.badge(t("badge.ready"), "ok") : UI.badge(t("badge.unavailable"), "muted")}</td>
            <td style="color:var(--text-secondary)">${esc(e.reason || t("doctor.ready_desc"))}</td>
          </tr>
        `
      )
      .join("");

    const overall = String(doc.overall_status || "ok").toLowerCase();
    const overallTone = overall === "healthy" || overall === "pass" ? "ok" : overall === "unhealthy" || overall === "fail" ? "danger" : "warn";

    return `
      <div class="kpi-strip" style="margin-bottom:14px">
        ${UI.kpi(t("doctor.overall"), overall.toUpperCase(), "", overallTone)}
        ${UI.kpi(t("doctor.python"), doc.python_version || "—")}
        ${UI.kpi(t("doctor.adb"), (doc.devices || []).length)}
        ${UI.kpi(t("doctor.engines_ready"), (doc.engines || []).filter((e) => e.available).length)}
      </div>
      <h4 style="font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted);margin:12px 0 6px">${esc(t("doctor.sec_engines"))}</h4>
      <table class="data-table" style="margin-bottom:16px">
        <thead><tr><th>${esc(t("doctor.col_engine"))}</th><th>${esc(t("common.status"))}</th><th>${esc(t("common.detail"))}</th></tr></thead>
        <tbody>${engRows}</tbody>
      </table>
      <h4 style="font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted);margin:12px 0 6px">${esc(t("doctor.sec_deps"))}</h4>
      <table class="data-table">
        <thead><tr><th>${esc(t("doctor.col_check"))}</th><th>${esc(t("common.status"))}</th><th>${esc(t("common.detail"))}</th><th>${esc(t("doctor.col_remediation"))}</th></tr></thead>
        <tbody>${checkRows}</tbody>
      </table>
    `;
  }

  function renderShortcutsModalHtml() {
    const items = [
      { kbd: "⌘K / Ctrl+K", label: t("shortcuts.cmd_palette") },
      { kbd: "/", label: t("shortcuts.quick_filter") },
      { kbd: "?", label: t("shortcuts.help") },
      { kbd: "Esc", label: t("shortcuts.close") },
      { kbd: "1", label: t("nav.samples") },
      { kbd: "2", label: t("nav.overview") },
      { kbd: "3", label: t("nav.inspector") },
      { kbd: "4", label: t("nav.vmp") },
      { kbd: "5", label: t("nav.repair") },
      { kbd: "6", label: t("nav.pipeline") },
      { kbd: "7", label: t("nav.reports") },
      { kbd: "D", label: t("nav.doctor") },
      { kbd: "T", label: t("palette.cmd.drawer") },
      { kbd: "W", label: t("palette.cmd.workspace") },
    ];
    return `
      <p style="font-size:12.5px;color:var(--text-secondary);margin-bottom:14px">${esc(t("shortcuts.subtitle"))}</p>
      <div class="shortcut-grid">
        ${items
          .map(
            (it) => `
          <div class="shortcut-row">
            <span>${esc(it.label)}</span>
            <kbd class="mono">${esc(it.kbd)}</kbd>
          </div>
        `
          )
          .join("")}
      </div>
    `;
  }

  // =========================================================================
  // In-Place DOM Updaters (Zero Focus Loss on Live Typing)
  // =========================================================================

  function updateLocalLibraryTable() {
    const body = document.getElementById("localLibraryBody");
    const countEl = document.getElementById("localLibraryCount");
    if (!body) return false;
    const localItems = (Store.localLibrary && Store.localLibrary.items) || [];
    const filterQ = (Store.localFilter || "").trim().toLowerCase();
    const kindF = Store.localKindFilter || "all";
    const filteredLocal = localItems.filter((it) => {
      if (kindF !== "all" && it.kind !== kindF) return false;
      if (filterQ && !`${it.name} ${it.display_path}`.toLowerCase().includes(filterQ)) return false;
      return true;
    });
    if (countEl) countEl.textContent = String(filteredLocal.length);
    if (!filteredLocal.length) {
      body.innerHTML = `<div class="panel-body" style="color:var(--text-secondary)">${esc(t("samples.local.empty"))}</div>`;
      return true;
    }
    const localRows = buildLocalRowsHtml(filteredLocal);
    const existingTbody = document.getElementById("localLibraryTbody");
    if (existingTbody) {
      existingTbody.innerHTML = localRows;
    } else {
      body.innerHTML = `<div class="table-wrap"><table class="data-table">
        <thead><tr><th>${esc(t("samples.local.col.target"))}</th><th>${esc(t("common.type"))}</th><th class="num">${esc(t("samples.local.col.dex"))}</th><th class="num">${esc(t("common.size"))}</th><th class="num">${esc(t("samples.local.col.action"))}</th></tr></thead>
        <tbody id="localLibraryTbody">${localRows}</tbody>
      </table></div>`;
    }
    return true;
  }

  function updateDexClassPane() {
    const host = document.getElementById("dexClassListHost");
    const meta = document.getElementById("dexClassCountMeta");
    if (!host) return false;
    const page = Store.dex.classesPage;
    const list = (page && page.classes) || [];
    if (meta) meta.textContent = page ? `${list.length} / ${Number(page.total || 0)}` : "0";
    host.innerHTML = buildDexClassItemsHtml(list, Store.dex.selectedClass);
    return true;
  }

  function updateDexMethodPane() {
    const host = document.getElementById("dexMethodListHost");
    const meta = document.getElementById("dexMethodCountMeta");
    if (!host) return false;
    const detail = Store.dex.classDetail;
    const q = String(Store.dex.methodQuery || "").trim().toLowerCase();
    const total = detail ? (detail.methods || []).length : 0;
    const matched = detail
      ? (detail.methods || []).filter((m) => !q || `${m.name || ""} ${m.signature || ""} ${m.health || ""}`.toLowerCase().includes(q)).length
      : 0;
    if (meta) meta.textContent = q ? `${matched} / ${total}` : String(total);
    host.innerHTML = buildDexMethodItemsHtml(detail, Store.dex.methodQuery, Store.dex.selectedMethodKey);
    return true;
  }

  function updateDexStringsTable() {
    const tbody = document.getElementById("dexStringsTbody");
    const countEl = document.getElementById("dexStringsCountBadge");
    if (!tbody) return false;
    const hits = Store.dex.stringsHits || [];
    if (countEl) countEl.textContent = String(hits.length);
    tbody.innerHTML = buildDexStringsRowsHtml(hits, Store.dex.selectedDex);
    return true;
  }

  function updateVmpStubsTable() {
    const tbody = document.getElementById("vmpStubsTbody");
    const titleEl = document.getElementById("vmpStubsTitle");
    const sample = Store.activeSample;
    const vmp = sample && sample.vmp_result;
    if (!tbody || !vmp) return false;
    const q = (Store.vmpSearch || "").trim().toLowerCase();
    const filteredStubs = (vmp.vmp_methods || []).filter((m) => {
      if (!q) return true;
      return `${m.class_name || m.class || ""} ${m.method_name || m.method || ""} ${m.dex || ""}`.toLowerCase().includes(q);
    });
    if (titleEl) titleEl.textContent = t("vmp.stubs.title", { count: filteredStubs.length });
    tbody.innerHTML = buildVmpStubRowsHtml(filteredStubs, sample.file_available !== false);
    return true;
  }

  function updateXrefPanel() {
    const host = document.getElementById("xrefResultsHost");
    const sample = Store.activeSample;
    const xref = sample && sample.xref_result;
    if (!host || !xref) return false;
    host.innerHTML = buildXrefBodyHtml(xref, sample.file_available !== false);
    return true;
  }

  global.UnpackViews = {
    samples: renderSamplesView,
    overview: renderOverviewView,
    inspector: renderInspectorView,
    repair: renderRepairView,
    vmp: renderVmpView,
    pipeline: renderPipelineView,
    reports: renderReportsView,
    renderTaskDrawer,
    renderDoctorModalHtml,
    renderShortcutsModalHtml,
    formatDisasmPlainText,
    collectAllXrefIocLines,
    updateLocalLibraryTable,
    updateDexClassPane,
    updateDexMethodPane,
    updateDexStringsTable,
    updateVmpStubsTable,
    updateXrefPanel,
  };
})(window);
