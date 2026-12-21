/* My-Blog Admin · 交互层（本地 Layui 2.13.8 + 本地 Vditor 3.11.3，无内联脚本）
   覆盖：明暗切换（cb-darkmode）、移动端抽屉导航、用户下拉、Layui 表单/确认层/日期、
   内核密码重验弹窗、封面上传、Vditor 初始化（同源外部图标预载由 post_edit 模板完成）。 */
(function () {
  "use strict";

  var meta = document.querySelector('meta[name="csrf-token"]');
  window.CB_ADMIN = window.CB_ADMIN || { csrfToken: meta ? meta.getAttribute("content") : "" };
  var STORAGE_KEY = "cb-darkmode";
  var SIDE_BREAKPOINT = 860;

  function escapeHtml(text) {
    return String(text).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function message(text, icon) {
    var layer = window.CB_ADMIN && window.CB_ADMIN.layer;
    if (layer && typeof layer.msg === "function") {
      layer.msg(escapeHtml(text || "操作完成"), { icon: typeof icon === "number" ? icon : 2, time: 1800 });
    } else {
      window.alert(text || "操作完成");
    }
  }

  /* ---------- 明暗模式（与前台默认主题共用 cb-darkmode 键） ---------- */
  function storedPreference() {
    try { return window.localStorage.getItem(STORAGE_KEY); } catch (err) { return null; }
  }
  function savePreference(value) {
    try { window.localStorage.setItem(STORAGE_KEY, value); } catch (err) { /* 隐私模式下静默失败 */ }
  }
  function applyDarkMode(enable) {
    document.documentElement.classList.toggle("darkmode", enable);
    var icon = document.getElementById("admin-darkmode-icon");
    if (icon) {
      icon.classList.remove("layui-icon-moon", "layui-icon-light");
      icon.classList.add(enable ? "layui-icon-light" : "layui-icon-moon");
    }
    if (window.cbVditor && typeof window.cbVditor.setTheme === "function") {
      try { window.cbVditor.setTheme(enable ? "dark" : "classic", enable ? "dark" : "light"); } catch (err) { /* Vditor 未就绪时静默 */ }
    }
  }
  function initDarkMode() {
    applyDarkMode(document.documentElement.classList.contains("darkmode"));
    var toggle = document.getElementById("admin-darkmode-toggle");
    if (toggle) {
      toggle.addEventListener("click", function () {
        var dark = document.documentElement.classList.contains("darkmode");
        applyDarkMode(!dark);
        savePreference(!dark ? "true" : "false");
      });
    }
    if (window.matchMedia) {
      var media = window.matchMedia("(prefers-color-scheme: dark)");
      var follow = function (ev) { if (storedPreference() === null) { applyDarkMode(ev.matches); } };
      if (typeof media.addEventListener === "function") { media.addEventListener("change", follow); }
      else if (typeof media.addListener === "function") { media.addListener(follow); }
    }
  }

  /* ---------- 移动端侧栏抽屉 ---------- */
  function initSidebar() {
    var toggle = document.getElementById("admin-side-toggle");
    var side = document.getElementById("admin-side");
    var overlay = document.getElementById("admin-side-overlay");
    if (!toggle || !side) { return; }
    function closeSidebar() {
      side.classList.remove("open");
      if (overlay) { overlay.classList.remove("open"); }
      toggle.setAttribute("aria-expanded", "false");
    }
    toggle.addEventListener("click", function () {
      var open = side.classList.toggle("open");
      if (overlay) { overlay.classList.toggle("open", open); }
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    if (overlay) { overlay.addEventListener("click", closeSidebar); }
    side.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        if (window.innerWidth > SIDE_BREAKPOINT) { return; }
        var href = this.getAttribute("href") || "";
        if (href === "" || href === "#" || href.indexOf("javascript:") === 0) { return; }
        if (this.getAttribute("target") === "_blank") { return; }
        closeSidebar();
      });
    });
  }

  /* ---------- 顶栏用户下拉 ---------- */
  function initUserMenu() {
    var trigger = document.getElementById("adminUserTrigger");
    var menu = document.getElementById("adminUserMenu");
    if (!trigger || !menu) { return; }
    function setMenu(open) {
      menu.hidden = !open;
      trigger.setAttribute("aria-expanded", open ? "true" : "false");
    }
    trigger.addEventListener("click", function (event) {
      event.stopPropagation();
      setMenu(menu.hidden);
    });
    document.addEventListener("click", function (event) {
      if (!menu.hidden && !menu.contains(event.target) && !trigger.contains(event.target)) { setMenu(false); }
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") { setMenu(false); }
    });
  }

  /* ---------- 闪存关闭 / 自动收起 ---------- */
  function initFlash() {
    document.querySelectorAll(".ui-flash, .admin-flash").forEach(function (flash) {
      var close = flash.querySelector(".ui-flash-close, .admin-flash-close");
      if (close) { close.addEventListener("click", function () { flash.remove(); }); }
      var persistent = flash.classList.contains("err") || flash.classList.contains("error") ||
        flash.classList.contains("warn") || flash.classList.contains("ui-flash-error") ||
        flash.classList.contains("ui-flash-warn");
      if (!persistent) {
        window.setTimeout(function () { if (flash.parentNode) { flash.remove(); } }, 6500);
      }
    });
  }

  /* ---------- 原生文件输入的相邻文件名回显 ---------- */
  function updateFileName(input, fallback) {
    var field = input.closest(".upload-drop, .upload-inline, .upload-field");
    var label = field ? field.querySelector(".ui-file-name") : null;
    if (label) { label.textContent = (input.files && input.files[0]) ? input.files[0].name : (label.dataset.empty || fallback || "未选择文件"); }
  }
  function initFileInputs() {
    document.querySelectorAll("input[type=file].js-file-input").forEach(function (input) {
      input.addEventListener("change", function () { updateFileName(input, "未选择文件"); });
    });
  }

  /* ---------- 图片上传（封面/头像） ---------- */
  function uploadImage(fileInput, button, onDone) {
    if (!fileInput || !fileInput.files || !fileInput.files[0]) { message("请选择图片", 0); return; }
    var formData = new FormData();
    formData.append("file", fileInput.files[0]);
    var endpoint = button.dataset.uploadUrl || "";
    if (!endpoint) { message("上传地址未配置", 0); return; }
    var original = button.textContent;
    button.disabled = true;
    button.textContent = "上传中…";
    fetch(endpoint, {
      method: "POST",
      body: formData,
      credentials: "same-origin",
      headers: { "X-Requested-With": "XMLHttpRequest", "X-CSRF-Token": window.CB_ADMIN.csrfToken }
    }).then(function (response) { return response.json(); }).then(function (json) {
      if (json && json.code === 0 && json.data) {
        onDone(json.data);
        message("上传成功", 1);
      } else {
        message((json && json.msg) || "上传失败", 0);
      }
    }).catch(function () {
      message("网络错误，上传失败", 0);
    }).finally(function () {
      button.disabled = false;
      button.textContent = original;
      fileInput.value = "";
      updateFileName(fileInput, "未选择文件");
    });
  }
  function initUploads() {
    var coverBtn = document.getElementById("coverUploadBtn");
    var coverInput = document.getElementById("coverFile");
    if (coverBtn && coverInput) {
      var applyCover = function () {
        uploadImage(coverInput, coverBtn, function (data) {
          var pathInput = document.getElementById("coverPath");
          var preview = document.getElementById("coverPreview");
          if (pathInput) { pathInput.value = data.path || ""; }
          if (preview && data.url) { preview.src = data.url; preview.hidden = false; }
        });
      };
      coverBtn.addEventListener("click", function () {
        if (coverInput.files && coverInput.files[0]) { applyCover(); } else { coverInput.click(); }
      });
      coverInput.addEventListener("change", function () {
        var label = document.querySelector("[data-cover-file-name]");
        if (label) { label.textContent = (coverInput.files && coverInput.files[0]) ? coverInput.files[0].name : "未选择图片"; }
        if (coverInput.files && coverInput.files[0]) { applyCover(); }
      });
    }
    var avatarBtn = document.getElementById("avatarUploadBtn");
    var avatarInput = document.getElementById("avatarFile");
    if (avatarBtn && avatarInput) {
      avatarBtn.addEventListener("click", function () { avatarInput.click(); });
      avatarInput.addEventListener("change", function () {
        if (!avatarInput.files || !avatarInput.files[0]) { return; }
        uploadImage(avatarInput, avatarBtn, function (data) {
          var pathInput = document.getElementById("avatarPath");
          if (pathInput) { pathInput.value = data.path || ""; }
          var preview = document.getElementById("avatarPreview");
          var initial = document.getElementById("avatarInitial");
          if (preview && data.url) { preview.src = data.url; preview.hidden = false; }
          if (initial) { initial.hidden = true; }
          message("头像已上传，保存资料后生效", 1);
        });
      });
    }
  }

  /* ---------- 导航拖拽排序（仅顶级项手柄可拖；子项随父行成组移动） ---------- */
  function initNavSort() {
    var table = document.querySelector(".nav-table");
    if (!table) { return; }
    var tbody = table.querySelector("tbody");
    var orderInput = document.querySelector('input[name="nav_order"]');
    if (!tbody || !orderInput) { return; }
    var draggingGroup = null;

    function rowOf(node) {
      var el = node && node.nodeType === 1 ? node : (node && node.parentElement);
      while (el && el !== tbody) {
        if (el.tagName === "TR") { return el; }
        el = el.parentElement;
      }
      return null;
    }
    function isTopRow(row) {
      return !!row && row.getAttribute("data-parent") === "-1";
    }
    function groupOf(row) {
      var group = [row];
      var rowIndex = row.getAttribute("data-row");
      var next = row.nextElementSibling;
      while (next && next.getAttribute("data-parent") === rowIndex) {
        group.push(next);
        next = next.nextElementSibling;
      }
      return group;
    }
    function updateOrder() {
      var indices = [];
      Array.prototype.forEach.call(tbody.children, function (tr) {
        if (tr.hasAttribute("data-row")) { indices.push(tr.getAttribute("data-row")); }
      });
      orderInput.value = indices.join(",");
    }
    function clearDropMarkers() {
      tbody.querySelectorAll(".is-drop-before, .is-drop-after").forEach(function (tr) {
        tr.classList.remove("is-drop-before", "is-drop-after");
      });
    }
    function clearState() {
      if (draggingGroup) {
        draggingGroup.forEach(function (tr) { tr.classList.remove("is-dragging"); });
        draggingGroup = null;
      }
      clearDropMarkers();
    }

    tbody.addEventListener("dragstart", function (event) {
      var handle = event.target && event.target.closest ? event.target.closest(".nav-drag-handle") : null;
      var row = handle ? rowOf(handle) : null;
      if (!row || !isTopRow(row)) {
        event.preventDefault();
        return;
      }
      draggingGroup = groupOf(row);
      draggingGroup.forEach(function (tr) { tr.classList.add("is-dragging"); });
      if (event.dataTransfer) {
        event.dataTransfer.effectAllowed = "move";
        try { event.dataTransfer.setData("text/plain", row.getAttribute("data-row") || ""); } catch (ignore) {}
      }
    });

    tbody.addEventListener("dragover", function (event) {
      if (!draggingGroup) { return; }
      var target = rowOf(event.target);
      if (!target || !isTopRow(target) || draggingGroup.indexOf(target) !== -1) { return; }
      event.preventDefault();
      if (event.dataTransfer) { event.dataTransfer.dropEffect = "move"; }
      clearDropMarkers();
      var rect = target.getBoundingClientRect();
      target.classList.add(event.clientY < rect.top + rect.height / 2 ? "is-drop-before" : "is-drop-after");
    });

    tbody.addEventListener("drop", function (event) {
      if (!draggingGroup) { return; }
      var target = rowOf(event.target);
      if (!target || !isTopRow(target) || draggingGroup.indexOf(target) !== -1) { return; }
      event.preventDefault();
      var rect = target.getBoundingClientRect();
      var before = event.clientY < rect.top + rect.height / 2;
      var group = draggingGroup;
      var targetGroup = groupOf(target);
      var anchor = before ? target : targetGroup[targetGroup.length - 1].nextSibling;
      group.forEach(function (tr) { tbody.insertBefore(tr, anchor); });
      updateOrder();
      clearState();
    });

    tbody.addEventListener("dragend", clearState);
  }

  /* ---------- 内核密码重验弹窗 ---------- */
  function initPasswordDialog() {
    var dialog = document.getElementById("kernel-password-dialog");
    var pendingForm = null;
    if (!dialog) { return; }
    var dialogForm = dialog.querySelector("[data-kernel-password-form]");
    var pwdInput = dialog.querySelector('input[name="current_password"]');
    var cancelBtn = dialog.querySelector("[data-kernel-password-cancel]");
    var closeDialog = function () {
      dialog.hidden = true;
      if (pwdInput) { pwdInput.value = ""; }
      pendingForm = null;
    };
    if (cancelBtn) { cancelBtn.addEventListener("click", closeDialog); }
    document.addEventListener("keydown", function (event) { if (event.key === "Escape" && !dialog.hidden) { closeDialog(); } });
    dialog.addEventListener("click", function (event) { if (event.target === dialog) { closeDialog(); } });
    document.querySelectorAll("form[data-confirm-password]").forEach(function (secureForm) {
      secureForm.addEventListener("submit", function (event) {
        if (secureForm.dataset.kernelConfirmed === "1") { delete secureForm.dataset.kernelConfirmed; return; }
        event.preventDefault();
        pendingForm = secureForm;
        dialog.hidden = false;
        if (pwdInput) { pwdInput.value = ""; pwdInput.focus(); }
      });
    });
    if (dialogForm) {
      dialogForm.addEventListener("submit", function (event) {
        event.preventDefault();
        if (!pendingForm || !pwdInput || pwdInput.value === "") { return; }
        pendingForm.querySelectorAll("input[data-kernel-password-injected]").forEach(function (el) { el.remove(); });
        var hidden = document.createElement("input");
        hidden.type = "hidden";
        hidden.name = "current_password";
        hidden.value = pwdInput.value;
        hidden.setAttribute("data-kernel-password-injected", "1");
        pendingForm.appendChild(hidden);
        pendingForm.dataset.kernelConfirmed = "1";
        var target = pendingForm;
        closeDialog();
        if (typeof window.CB_ADMIN.syncEditor === "function") { window.CB_ADMIN.syncEditor(); }
        if (typeof target.requestSubmit === "function") { target.requestSubmit(); } else { HTMLFormElement.prototype.submit.call(target); }
      });
    }
  }

  /* ---------- 确认弹层（data-confirm 表单；排除密码重验表单） ---------- */
  function initConfirmForms(layer) {
    document.querySelectorAll("form[data-confirm]").forEach(function (formItem) {
      if (formItem.hasAttribute("data-confirm-password")) { return; }
      if (formItem.dataset.confirmBound === "1") { return; }
      formItem.dataset.confirmBound = "1";
      formItem.addEventListener("submit", function (event) {
        if (formItem.dataset.confirmed === "1") {
          delete formItem.dataset.confirmed;
          return;
        }
        event.preventDefault();
        var prompt = formItem.dataset.confirm || "确认执行此操作？";
        function proceed() {
          formItem.dataset.confirmed = "1";
          if (typeof formItem.requestSubmit === "function") { formItem.requestSubmit(); }
          else { HTMLFormElement.prototype.submit.call(formItem); }
        }
        if (layer && typeof layer.confirm === "function") {
          layer.confirm(escapeHtml(prompt).replace(/\n/g, "<br>"), {
            title: "操作确认",
            icon: 3,
            btn: ["确认", "取消"],
            skin: "admin-confirm"
          }, function (index) {
            if (layer.close) { layer.close(index); }
            proceed();
          });
        } else if (window.confirm(prompt)) {
          proceed();
        }
      });
    });
  }

  /* ---------- 日期筛选（laydate 本地化；值保持 YYYY-MM-DD） ---------- */
  function initDateFields(laydate) {
    if (!laydate) { return; }
    document.querySelectorAll(".js-date").forEach(function (input) {
      laydate.render({ elem: input, type: "date", trigger: "click", format: "yyyy-MM-dd", theme: "#4A7C7E" });
    });
    document.querySelectorAll(".cb-date-range").forEach(function (el) {
      var fromSel = el.getAttribute("data-from");
      var toSel = el.getAttribute("data-to");
      laydate.render({
        elem: el,
        type: "date",
        format: "yyyy-MM-dd",
        range: "~",
        done: function (value) {
          var fromEl = fromSel ? document.querySelector(fromSel) : null;
          var toEl = toSel ? document.querySelector(toSel) : null;
          if (!fromEl || !toEl) { return; }
          if (!value) { fromEl.value = ""; toEl.value = ""; return; }
          var parts = value.split("~");
          fromEl.value = (parts[0] || "").replace(/^\s+|\s+$/g, "");
          toEl.value = (parts[1] || "").replace(/^\s+|\s+$/g, "");
        }
      });
    });
  }

  /* ---------- Vditor（本地 cdn/emoji/preview/图标；严格 CSP 下无内联脚本） ---------- */
  function initVditor() {
    var host = document.getElementById("vditor");
    var area = document.getElementById("contentArea");
    if (!(host && area)) { return; }
    var showFallback = function () {
      host.style.visibility = "visible";
      host.style.display = "none";
      area.style.display = "";
      area.classList.add("editor-fallback");
      area.style.display = "block";
    };
    // 后台 CSP 禁止内联脚本：编辑器配置由模板经 data-editor-config 传递，此处解析后写入 CB_EDITOR。
    var cfg = window.CB_EDITOR;
    if (host.dataset && host.dataset.editorConfig) {
      try {
        var parsedConfig = JSON.parse(host.dataset.editorConfig);
        if (parsedConfig && typeof parsedConfig === "object") {
          cfg = parsedConfig;
          window.CB_EDITOR = cfg;
        }
      } catch (ignore) {}
    }
    if (!(cfg && typeof window.Vditor === "function")) {
      showFallback();
      return;
    }
    var isDark = document.documentElement.classList.contains("darkmode");
    try {
      var syncEditorValue = function () {
        if (window.cbVditor && typeof window.cbVditor.getValue === "function") {
          var latest = window.cbVditor.getValue();
          if (typeof latest === "string") { area.value = latest; }
        }
      };
      window.CB_ADMIN.syncEditor = syncEditorValue;
      if (area.form) { area.form.addEventListener("submit", syncEditorValue, true); }
      area.style.display = "none";
      host.style.visibility = "hidden";
      var editorOptions = {
        cdn: cfg.cdn,
        lang: cfg.lang || "zh_CN",
        icon: cfg.icon || "ant",
        emojiPath: cfg.emojiPath,
        height: Math.max(440, Math.min(720, window.innerHeight - 300)),
        mode: "sv",
        theme: isDark ? "dark" : "classic",
        value: area.value,
        cache: { enable: false },
        preview: {
          math: { engine: "KaTeX", inlineDigit: true },
          theme: { current: isDark ? "dark" : "light", path: cfg.previewPath }
        },
        toolbarConfig: { pin: true },
        outline: { enable: false, position: "left" },
        upload: {
          url: cfg.uploadUrl,
          fieldName: "file",
          extraData: { _csrf: cfg.csrf },
          max: 2 * 1024 * 1024,
          accept: "image/jpeg,image/png,image/webp,image/gif",
          success: function (editor, responseText) {
            var resp = null;
            try { resp = JSON.parse(responseText); } catch (err) { resp = null; }
            if (resp && resp.code === 0 && resp.data && resp.data.url) {
              if (window.cbVditor && typeof window.cbVditor.insertValue === "function") {
                window.cbVditor.insertValue("![" + (resp.data.name || "image") + "](" + resp.data.url + ")\n");
                return;
              }
            }
            if (window.cbVditor && typeof window.cbVditor.tip === "function") {
              window.cbVditor.tip((resp && resp.msg) || cfg.failed || "上传失败", 3000);
            }
          }
        },
        input: function (value) { area.value = value; },
        after: function () {
          window.cbEditorReady = true;
          host.style.visibility = "visible";
          host.style.minHeight = "460px";
        }
      };
      window.cbVditor = new window.Vditor("vditor", editorOptions);
      host.style.visibility = "visible";
      // 若本地子资源加载失败，恢复纯文本输入框而不是留下空白编辑区。
      window.setTimeout(function () {
        if (!window.cbEditorReady) {
          showFallback();
        }
      }, 8000);
    } catch (err) {
      showFallback();
    }
  }

  function boot(layui) {
    var form = layui && layui.form;
    var layer = layui && layui.layer;
    var laydate = layui && layui.laydate;
    if (form && typeof form.render === "function") {
      form.render();
    }
    if (layer) { window.CB_ADMIN.layer = layer; }
    if (layui && layui.element && typeof layui.element.render === "function") {
      try { layui.element.render(); } catch (ignore) {}
    }
    initConfirmForms(layer);
    initDateFields(laydate);
  }

  function initPage() {
    initDarkMode();
    initSidebar();
    initUserMenu();
    initFlash();
    initFileInputs();
    initUploads();
    initNavSort();
    initPasswordDialog();
    initVditor();
    if (window.layui && typeof window.layui.use === "function") {
      window.layui.use(["form", "layer", "laydate", "element"], function () { boot(window.layui); });
    } else {
      boot(null);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initPage);
  } else {
    initPage();
  }
})();
