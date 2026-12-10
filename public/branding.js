// Puts the configured instance name (FUSE_INSTANCE_NAME) into the page chrome.
// The name comes from /api/config. Until it arrives, the static "Fuse" text in
// the markup stays. Loaded before each page script so window.FuseBranding is
// ready for it.
(function () {
  "use strict";

  var DEFAULT = "Fuse";

  // A <base href> (for sub-path deploys) makes a fragment link such as the skip
  // link resolve against the base, not this page. Point it at the current URL so
  // the skip link still jumps within this page.
  var skip = document.querySelector("a.skip-link");
  if (skip) {
    var frag = skip.getAttribute("href");
    if (frag && frag.charAt(0) === "#") {
      skip.setAttribute("href", window.location.pathname + window.location.search + frag);
    }
  }

  function apply(name) {
    var instance = name || DEFAULT;

    var nodes = document.querySelectorAll("[data-instance-name]");
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].textContent = instance;
      var label = nodes[i].getAttribute("aria-label");
      if (label && label.indexOf(DEFAULT) !== -1) {
        nodes[i].setAttribute("aria-label", label.split(DEFAULT).join(instance));
      }
    }

    // Update the static document title. Dynamic titles read FuseBranding.name.
    if (instance !== DEFAULT && document.title.indexOf(DEFAULT) !== -1) {
      document.title = document.title.split(DEFAULT).join(instance);
    }

    window.FuseBranding.name = instance;
  }

  var resolveReady;
  window.FuseBranding = {
    name: DEFAULT,
    ready: new Promise(function (resolve) { resolveReady = resolve; }),
    apply: apply,
  };

  fetch("api/config")
    .then(function (resp) { return resp.ok ? resp.json() : {}; })
    .then(function (cfg) { apply(cfg && cfg.instanceName); })
    .catch(function () { apply(DEFAULT); })
    .then(function () { resolveReady(window.FuseBranding.name); });
})();
