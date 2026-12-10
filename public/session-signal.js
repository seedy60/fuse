// Cross-tab session signal.
//
// A session can end in one tab (a logout there, or a token the server refuses)
// while other tabs still show the fuse list. Those items hold a share key and an
// owner token in their button closures, so they must go at once, even when the
// browser is offline. `localStorage` is the only store every tab of this origin
// shares, and its `storage` event fires in the other tabs only, so the tab that
// ends the session does not react to its own signal.
//
// The signal carries a fingerprint of the ended token, so a tab that holds a
// different session of the same account keeps that session. The fingerprint is
// not cryptographic: it only tells two tabs whether they share a token, and the
// value it protects is already in the same store or in this tab's own storage.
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

  // FNV-1a over the token. Stable across tabs, short, and cheap to compute at
  // click time. A collision can only clear a tab that holds another session.
  function fingerprint(token) {
    const text = String(token || "");
    let hash = 0x811c9dc5;
    for (let index = 0; index < text.length; index += 1) {
      hash ^= text.charCodeAt(index);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash.toString(16).padStart(8, "0");
  }

  function createSessionSignal(storage, target) {
    return {
      fingerprint,
      // Tells the other tabs that the session holding `token` ended. Never
      // throws: a blocked store (private mode, full quota) must not stop the
      // local logout.
      send(token) {
        if (!token) return;
        try {
          storage.setItem(SIGNAL_KEY, fingerprint(token) + "." + Date.now());
        } catch (_) {
          // The tab that ends the session still clears itself.
        }
      },
      // handler(fingerprint) runs when another tab ends a session. The argument
      // is the ended token's fingerprint, or null when the shared session entry
      // was removed without a signal.
      watch(handler) {
        if (!target || typeof target.addEventListener !== "function") return;
        target.addEventListener("storage", function (event) {
          if (!event) return;
          if (event.key === SIGNAL_KEY && event.newValue) {
            handler(String(event.newValue).split(".")[0] || null);
            return;
          }
          if (event.key === SESSION_KEY && event.newValue === null) handler(null);
        });
      },
    };
  }

  return { SIGNAL_KEY, SESSION_KEY, fingerprint, createSessionSignal };
});
