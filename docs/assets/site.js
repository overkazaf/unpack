/* ══════════════════════════════════════════════════════════════════════
   +5 // terminal theme — Shared Runtime for UNPACK (index.html + subpages)
   Uses canonical localStorage('pref-theme') & localStorage('pref-lang')
   Supports [paper]/[crt], [EN]/[中文], reading progress, [^] top,
   auto .p5-code window bars + [copy], SVG/PNG export, CLI filter,
   and sanitized Studio screenshot zoom lightbox.
   ══════════════════════════════════════════════════════════════════════ */
(function () {
  "use strict";

  var THEME_KEY = "pref-theme";
  var LEGACY_THEME_KEY = "unpack-docs-theme";
  var LANG_KEY = "pref-lang";
  var LEGACY_LANG_KEY = "unpack-docs-lang";

  function safeGet(key) {
    try { return window.localStorage.getItem(key); } catch (_) { return null; }
  }
  function safeSet(key, val) {
    try { window.localStorage.setItem(key, val); } catch (_) {}
  }

  function applyTheme(theme) {
    var resolved = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", resolved);
    safeSet(THEME_KEY, resolved);
    var label = resolved === "dark" ? "[paper]" : "[crt]";
    var title = resolved === "dark" ? "Switch to Paper Terminal (Light)" : "Switch to CRT Phosphor (Dark)";
    document.querySelectorAll('[data-action="toggle-theme"], [data-theme-toggle]').forEach(function (btn) {
      btn.textContent = label;
      btn.title = title;
      btn.setAttribute("aria-pressed", resolved === "light" ? "true" : "false");
    });
  }

  function applyLang(lang) {
    var resolved = lang === "zh" ? "zh" : "en";
    document.documentElement.setAttribute("data-lang", resolved);
    document.documentElement.setAttribute("lang", resolved === "zh" ? "zh-CN" : "en");
    safeSet(LANG_KEY, resolved);

    var root = document.documentElement;
    var titleAttr = resolved === "zh" ? root.getAttribute("data-title-zh") : root.getAttribute("data-title-en");
    if (titleAttr) document.title = titleAttr;

    document.querySelectorAll('[data-action="toggle-lang"]').forEach(function (btn) {
      btn.textContent = resolved === "zh" ? "[EN]" : "[中文]";
      btn.title = resolved === "zh" ? "Switch to English" : "切换至中文";
    });

    document.querySelectorAll("[data-set-lang]").forEach(function (btn) {
      var target = btn.getAttribute("data-set-lang");
      var active = target === resolved;
      btn.textContent = target === "zh" ? "[中文]" : "[EN]";
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    document.querySelectorAll("[data-ph-en][data-ph-zh]").forEach(function (el) {
      el.setAttribute("placeholder", resolved === "zh" ? el.getAttribute("data-ph-zh") : el.getAttribute("data-ph-en"));
    });
  }

  // Boot theme + lang immediately if script loaded early or on DOMContentLoaded
  var bootTheme = safeGet(THEME_KEY) || safeGet(LEGACY_THEME_KEY) || "dark";
  var params = new URLSearchParams(window.location.search);
  var bootLang = params.get("lang") || safeGet(LANG_KEY) || safeGet(LEGACY_LANG_KEY);
  if (!bootLang) {
    bootLang = ((navigator.language || "en").toLowerCase().indexOf("zh") === 0) ? "zh" : "en";
  }
  document.documentElement.setAttribute("data-theme", bootTheme === "light" ? "light" : "dark");
  document.documentElement.setAttribute("data-lang", bootLang === "zh" ? "zh" : "en");

  function flashButton(btn, label) {
    var orig = btn.textContent;
    btn.textContent = label;
    btn.classList.add("copied");
    window.setTimeout(function () {
      btn.textContent = orig;
      btn.classList.remove("copied");
    }, 1500);
  }

  function initChrome() {
    applyTheme(document.documentElement.getAttribute("data-theme") || "dark");
    applyLang(document.documentElement.getAttribute("data-lang") || "en");

    // Reading progress bar
    var prog = document.getElementById("reading-progress");
    if (!prog) {
      prog = document.createElement("div");
      prog.id = "reading-progress";
      document.body.prepend(prog);
    }

    // Floating [^] top button
    var topBtn = document.getElementById("back-to-top");
    if (!topBtn) {
      topBtn = document.createElement("button");
      topBtn.type = "button";
      topBtn.id = "back-to-top";
      topBtn.textContent = "[^] top";
      topBtn.setAttribute("aria-label", "Back to top");
      document.body.appendChild(topBtn);
    }
    topBtn.addEventListener("click", function () {
      window.scrollTo({ top: 0, behavior: "smooth" });
    });

    window.addEventListener("scroll", function () {
      var total = document.documentElement.scrollHeight - window.innerHeight;
      var pct = total > 0 ? Math.min(100, Math.max(0, (window.scrollY / total) * 100)) : 0;
      prog.style.width = pct + "%";
      topBtn.classList.toggle("visible", window.scrollY > 360);
    }, { passive: true });

    // Theme toggles
    document.querySelectorAll('[data-action="toggle-theme"], [data-theme-toggle]').forEach(function (btn) {
      btn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme") || "dark";
        applyTheme(cur === "dark" ? "light" : "dark");
      });
    });

    // Language toggles
    document.querySelectorAll('[data-action="toggle-lang"]').forEach(function (btn) {
      btn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-lang") || "en";
        applyLang(cur === "en" ? "zh" : "en");
      });
    });
    document.querySelectorAll("[data-set-lang]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        applyLang(btn.getAttribute("data-set-lang"));
      });
    });

    // Mobile burger drawer on subpages
    var burger = document.querySelector("[data-nav-burger]");
    var drawer = document.getElementById("mobileDrawer");
    if (burger && drawer) {
      burger.addEventListener("click", function () {
        var isOpen = drawer.classList.toggle("open");
        burger.setAttribute("aria-expanded", isOpen ? "true" : "false");
      });
      drawer.querySelectorAll("a").forEach(function (link) {
        link.addEventListener("click", function () {
          drawer.classList.remove("open");
          burger.setAttribute("aria-expanded", "false");
        });
      });
    }
  }

  function wireCopy(btn, pre) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy") || (pre ? (pre.innerText || pre.textContent || "") : "");
      if (!text) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text.trim()).then(function () {
          flashButton(btn, "[copied ✓]");
        });
      }
    });
  }

  function initCodeWindows() {
    // Wire canonical .p5-code blocks
    document.querySelectorAll(".p5-copy").forEach(function (btn) {
      var box = btn.closest(".p5-code");
      var pre = box ? box.querySelector("pre") : null;
      wireCopy(btn, pre);
    });

    // Auto-upgrade legacy .code-block on subpages into terminal windows
    document.querySelectorAll(".code-block").forEach(function (block) {
      if (block.querySelector(".p5-code-head")) return;
      var pre = block.querySelector("pre");
      if (!pre) return;

      var head = document.createElement("div");
      head.className = "p5-code-head";

      var left = document.createElement("span");
      left.className = "p5-code-head-left";
      left.innerHTML = '<span class="p5-dot"></span><span class="p5-dot"></span><span class="p5-dot"></span><span class="p5-code-lang">shell</span>';

      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "p5-copy";
      btn.textContent = "[copy]";

      head.appendChild(left);
      head.appendChild(btn);
      block.insertBefore(head, pre);
      wireCopy(btn, pre);
    });
  }

  /* Sanitized Studio Screenshot Zoom Lightbox */
  function initLightbox() {
    var shots = document.querySelectorAll("[data-zoomable]");
    if (!shots.length) return;

    var modal = document.getElementById("p5-lightbox");
    if (!modal) {
      modal = document.createElement("div");
      modal.id = "p5-lightbox";
      modal.className = "p5-lightbox";
      modal.setAttribute("role", "dialog");
      modal.setAttribute("aria-modal", "true");
      modal.innerHTML =
        '<div class="p5-lightbox-win">' +
          '<div class="p5-lightbox-bar">' +
            '<span class="p5-code-head-left"><span class="p5-dot"></span><span class="p5-dot"></span><span class="p5-dot"></span>' +
              '<span id="p5-lightbox-title" style="margin-left:6px;">studio://screenshot</span></span>' +
            '<button type="button" class="p5-lightbox-close" id="p5-lightbox-close">[ESC / close]</button>' +
          '</div>' +
          '<div class="p5-lightbox-body"><img id="p5-lightbox-img" src="" alt=""></div>' +
        '</div>';
      document.body.appendChild(modal);
    }

    var modalImg = document.getElementById("p5-lightbox-img");
    var modalTitle = document.getElementById("p5-lightbox-title");
    var closeBtn = document.getElementById("p5-lightbox-close");

    function closeLightbox() {
      modal.classList.remove("open");
    }

    function openLightbox(img) {
      modalImg.src = img.getAttribute("src");
      modalImg.alt = img.getAttribute("alt") || "UNPACK Studio Screenshot";
      modalTitle.textContent = img.getAttribute("data-caption") || img.getAttribute("alt") || "studio://preview";
      modal.classList.add("open");
    }

    shots.forEach(function (el) {
      var img = el.tagName.toLowerCase() === "img" ? el : el.querySelector("img");
      if (!img) return;
      el.setAttribute("tabindex", "0");
      el.addEventListener("click", function () { openLightbox(img); });
      el.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openLightbox(img);
        }
      });
    });

    if (closeBtn) closeBtn.addEventListener("click", closeLightbox);
    modal.addEventListener("click", function (e) {
      if (e.target === modal) closeLightbox();
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && modal.classList.contains("open")) {
        closeLightbox();
      }
    });
  }

  /* Interactive Packer Signature Filter on index.html */
  function initPackerFilter() {
    var inp = document.getElementById("packerFilterInput");
    var countEl = document.getElementById("packerFilterCount");
    if (!inp) return;
    var tags = Array.prototype.slice.call(document.querySelectorAll("[data-packer-tag]"));
    inp.addEventListener("input", function () {
      var q = inp.value.trim().toLowerCase();
      var shown = 0;
      tags.forEach(function (t) {
        var match = !q || (t.textContent || "").toLowerCase().indexOf(q) !== -1;
        t.hidden = !match;
        if (match) shown += 1;
      });
      if (countEl) countEl.textContent = shown + " / " + tags.length;
    });
  }

  /* Pure Client-Side SVG -> SVG / 2x PNG / Clipboard / Print-PDF Export */
  function serializeDiagramSvg(svg) {
    var clone = svg.cloneNode(true);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    var vb = (svg.getAttribute("viewBox") || "0 0 1000 800").split(/\s+/).map(Number);
    var width = vb[2] || 1000;
    var height = vb[3] || 800;
    clone.setAttribute("width", String(width));
    clone.setAttribute("height", String(height));

    var style = document.createElementNS("http://www.w3.org/2000/svg", "style");
    style.textContent = 'text { font-family: "JetBrains Mono", ui-monospace, Menlo, Consolas, monospace; dominant-baseline: central; }';
    var defs = clone.querySelector("defs") || clone.insertBefore(document.createElementNS("http://www.w3.org/2000/svg", "defs"), clone.firstChild);
    defs.appendChild(style);

    var bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    bg.setAttribute("width", String(width));
    bg.setAttribute("height", String(height));
    bg.setAttribute("fill", "#0a0d10");
    clone.insertBefore(bg, defs.nextSibling);

    var xml = '<?xml version="1.0" encoding="UTF-8"?>\n' + new XMLSerializer().serializeToString(clone);
    return { xml: xml, width: width, height: height };
  }

  function svgToPngBlob(svg, scale) {
    return new Promise(function (resolve, reject) {
      var data = serializeDiagramSvg(svg);
      var blob = new Blob([data.xml], { type: "image/svg+xml;charset=utf-8" });
      var url = URL.createObjectURL(blob);
      var img = new Image();
      img.onload = function () {
        try {
          var canvas = document.createElement("canvas");
          var s = scale || 2;
          canvas.width = data.width * s;
          canvas.height = data.height * s;
          var ctx = canvas.getContext("2d");
          ctx.fillStyle = "#0a0d10";
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          URL.revokeObjectURL(url);
          canvas.toBlob(function (pngBlob) {
            if (pngBlob) resolve(pngBlob);
            else reject(new Error("Canvas export failed"));
          }, "image/png");
        } catch (err) {
          URL.revokeObjectURL(url);
          reject(err);
        }
      };
      img.onerror = function (err) {
        URL.revokeObjectURL(url);
        reject(err);
      };
      img.src = url;
    });
  }

  function initDiagramExports() {
    document.querySelectorAll("[data-export-action]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var action = btn.getAttribute("data-export-action");
        var name = btn.getAttribute("data-export-name") || "unpack-diagram";
        var card = btn.closest(".diagram-card") || document;
        var svg = card.querySelector("svg[data-exportable]") || card.querySelector("svg");

        if (action === "pdf") { window.print(); return; }
        if (!svg) return;

        if (action === "svg") {
          var data = serializeDiagramSvg(svg);
          var blob = new Blob([data.xml], { type: "image/svg+xml;charset=utf-8" });
          var a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = name + ".svg";
          a.click();
          window.setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
          flashButton(btn, "[✓ SVG]");
          return;
        }

        if (action === "png") {
          svgToPngBlob(svg, 2).then(function (pngBlob) {
            var a = document.createElement("a");
            a.href = URL.createObjectURL(pngBlob);
            a.download = name + ".png";
            a.click();
            window.setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
            flashButton(btn, "[✓ PNG]");
          }).catch(function () { flashButton(btn, "[✗ err]"); });
          return;
        }

        if (action === "copy") {
          svgToPngBlob(svg, 2).then(function (pngBlob) {
            if (navigator.clipboard && window.ClipboardItem) {
              return navigator.clipboard.write([new window.ClipboardItem({ "image/png": pngBlob })]);
            }
            throw new Error("Clipboard image API unavailable");
          }).then(function () { flashButton(btn, "[✓ copied]"); })
            .catch(function () { flashButton(btn, "[✗ N/A]"); });
        }
      });
    });
  }

  /* CLI Subpage Interactive Search & Category Filter */
  function initCliFilter() {
    var searchInput = document.getElementById("cliSearchInput");
    var countEl = document.getElementById("cliResultCount");
    var cards = Array.prototype.slice.call(document.querySelectorAll(".cmd-card"));
    var pills = Array.prototype.slice.call(document.querySelectorAll("[data-cli-cat]"));
    if (!cards.length) return;

    var activeCat = "all";
    function applyFilter() {
      var q = searchInput ? searchInput.value.trim().toLowerCase() : "";
      var visible = 0;
      cards.forEach(function (card) {
        var cat = card.getAttribute("data-cat") || "";
        var hay = (card.getAttribute("data-search") || card.textContent || "").toLowerCase();
        var show = (activeCat === "all" || cat === activeCat) && (!q || hay.indexOf(q) !== -1);
        card.hidden = !show;
        if (show) visible += 1;
      });
      if (countEl) countEl.textContent = String(visible) + " / " + String(cards.length);
    }

    if (searchInput) searchInput.addEventListener("input", applyFilter);
    pills.forEach(function (pill) {
      pill.addEventListener("click", function () {
        activeCat = pill.getAttribute("data-cli-cat") || "all";
        pills.forEach(function (p) {
          var isAct = p === pill;
          p.classList.toggle("active", isAct);
          p.setAttribute("aria-pressed", isAct ? "true" : "false");
        });
        applyFilter();
      });
    });
    applyFilter();
  }

  function initShortcuts() {
    document.addEventListener("keydown", function (e) {
      var tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
      if (tag === "input" || tag === "textarea" || e.metaKey || e.ctrlKey || e.altKey) {
        if (e.key === "Escape" && (tag === "input" || tag === "textarea")) e.target.blur();
        return;
      }
      if (e.key === "/") {
        var inp = document.querySelector(".p5-filter-input, #cliSearchInput, input[type='search']");
        if (inp) { e.preventDefault(); inp.focus(); }
      } else if (e.key === "t") {
        var tb = document.querySelector('[data-action="toggle-theme"], [data-theme-toggle]');
        if (tb) tb.click();
      } else if (e.key === "l") {
        var lb = document.querySelector('[data-action="toggle-lang"]');
        if (lb) {
          lb.click();
        } else {
          var cur = document.documentElement.getAttribute("data-lang") || "en";
          applyLang(cur === "en" ? "zh" : "en");
        }
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initChrome();
    initCodeWindows();
    initLightbox();
    initPackerFilter();
    initDiagramExports();
    initCliFilter();
    initShortcuts();
  });
})();
