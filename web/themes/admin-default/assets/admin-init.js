/* My-Blog Admin · head bootstrap（同源外部脚本，严格 CSP 下可用）
   在样式渲染前应用已保存的明暗偏好，避免亮色闪屏；键 cb-darkmode 与前台默认主题共用。 */
(function () {
  "use strict";
  try {
    var saved = window.localStorage.getItem("cb-darkmode");
    var dark = saved === "true" || (saved === null && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    if (dark) {
      document.documentElement.classList.add("darkmode");
    }
  } catch (err) {
    /* 隐私模式下静默回退亮色 */
  }
})();
