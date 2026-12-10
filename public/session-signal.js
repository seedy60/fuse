// Cross-tab session signal.
//
// A session can end in one tab (a logout there, or a token the server refuses)
// while other tabs still show the fuse list. Those items hold a share key and an
// owner token in their button closures, so they must go at once, even when the
// browser is offline. `localStorage` is the only store every tab of this origin
// shares, and its `storage` event fires in the other tabs only, so the tab that
// ends the session does not react to its own signal.
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.FuseSessionSignal = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const SIGNAL_KEY = "fuseAccountLogout";
  const SESSION_KEY = "fuseAccountSession";

  function createSessionSignal(storage, target) {
    return {
      // Marks the session as ended for the other tabs. Never throws: a blocked
      // store (private mode, full quota) must not stop the local logout.
      send() {
        try {
          storage.setItem(SIGNAL_KEY, String(Date.now()));
        } catch (_) {
          // The tab that ends the session still clears itself.
        }
      },
      // handler() runs when another tab ends the session: it wrote the signal, or
      // it removed the shared session entry.
      watch(handler) {
        if (!target || typeof target.addEventListener !== "function") return;
        target.addEventListener("storage", function (event) {
          if (!event) return;
          if (event.key === SIGNAL_KEY && event.newValue) {
            handler();
            return;
          }
          if (event.key === SESSION_KEY && event.newValue === null) handler();
        });
      },
    };
  }

  return { SIGNAL_KEY, SESSION_KEY, createSessionSignal };
});
