// The Xrypt Browser link right-click menu. Selecting a Monero address or a monero: link on a page and choosing
// "Pay with Xrypt" opens the request in Xrypt's Send tab, where the user reviews and confirms it. This script
// holds and remembers nothing.
"use strict";

if (typeof importScripts === "function") {
  importScripts("shared.js"); // Chrome's service worker loads it here; Firefox lists shared.js in the manifest
}

const { ask, toPayable, originOf } = globalThis.XryptBridge;
const browserApi = globalThis.browser ?? globalThis.chrome;
const MENU_ID = "xrypt-pay";

// The browser keeps the menu across its own updates and restarts, and onInstalled runs again after each update
// of the extension or the browser. The existing item is removed first, since creating it again would fail on
// the duplicate id.
browserApi.runtime.onInstalled.addListener(async () => {
  try {
    await browserApi.contextMenus.removeAll();
  } catch {
    // no menu to remove
  }

  browserApi.contextMenus.create({
    id: MENU_ID,
    title: "Pay with Xrypt",
    contexts: ["selection"],
  });
});

browserApi.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID) {
    return;
  }

  const uri = toPayable(info.selectionText || "");
  if (!uri) {
    await flag(/^\s*monero:/iu.test(info.selectionText || "")
      ? "That payment link cannot be used because its amount or details are not valid."
      : "Select a single Monero address or payment link. A larger selection is too much to trust.");
    return;
  }

  // The origin is that of the frame holding the selection, since a page can embed another site. A frame with no web
  // address of its own (srcdoc, about:blank, data:, blob:) is named after the page around it.
  const reply = await ask({ type: "pay", uri, origin: originOf(info.frameUrl || "") || originOf(info.pageUrl || "") });
  if (reply.ok) {
    await flag("");
  } else {
    await flag(reply.error.message);
  }
});

// Shows a problem on the toolbar button (a "!" with a tooltip) until the next request.
async function flag(message) {
  try {
    await browserApi.action.setBadgeText({ text: message ? "!" : "" });
    await browserApi.action.setBadgeBackgroundColor({ color: "#E0A030" });
    await browserApi.action.setTitle({ title: message ? "Xrypt: " + message : "Xrypt" });
  } catch {
    // the badge is optional
  }
}
