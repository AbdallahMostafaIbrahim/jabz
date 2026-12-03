// Loaded before the app bundle: if the bundle fails to load or throws while
// starting, show the error instead of a blank window.
(function () {
  function show(msg) {
    var root = document.getElementById("root");
    if (!root || root.querySelector(".app")) return;
    root.innerHTML = "";
    var p = document.createElement("pre");
    p.style.cssText = "font: 12px ui-monospace, monospace; padding: 24px; white-space: pre-wrap; color: #c4231c";
    p.textContent = "Jabz failed to start:\n" + msg;
    root.appendChild(p);
  }
  window.addEventListener("error", function (e) {
    show(String((e.error && e.error.stack) || e.message || (e.target && e.target.src) || e));
  }, true);
  window.addEventListener("unhandledrejection", function (e) {
    show(String((e.reason && e.reason.stack) || e.reason));
  });
  setTimeout(function () {
    var b = document.getElementById("boot");
    if (b) b.textContent = "Still loading Jabz… (bundle has not started)";
  }, 8000);
})();
