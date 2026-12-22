// Tests the browser link extension logic with Node's built-in test runner and no dependencies: node --test extension/test
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import vm from "node:vm";
import { readFileSync, readdirSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { build, chromeIdFromKey, manifestVersion, zip } from "../build.mjs";

const require = createRequire(import.meta.url);
const shared = require("../src/shared.js");
const here = dirname(fileURLToPath(import.meta.url));

const MAIN = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
const STAGENET = "5" + MAIN.slice(1);
const SUB_MAIN = "8" + MAIN.slice(1);
const SUB_STAGENET = "7" + MAIN.slice(1);
const RLO = String.fromCodePoint(0x202e);
const ZWSP = String.fromCodePoint(0x200b);

test("addresses: shape only, every network, standard and integrated", () => {
  assert.ok(shared.isAddress(MAIN));
  assert.ok(shared.isAddress(STAGENET));
  assert.ok(shared.isAddress(MAIN + "1".repeat(11)));
  assert.ok(!shared.isAddress(MAIN.slice(1)));
  assert.ok(!shared.isAddress("3" + MAIN.slice(1)));
  assert.ok(!shared.isAddress(MAIN.slice(0, -1) + "0")); // 0 is not base58
  assert.ok(!shared.isAddress(null));
});

test("monero: links are read the way the app reads them", () => {
  const link = `monero:${MAIN}?tx_amount=1.25&tx_description=Rent%20July&recipient_name=Alice`;
  assert.deepEqual(shared.parseUri(link), { address: MAIN, amount: "1.25", description: "Rent July", recipient: "Alice" });
  assert.deepEqual(shared.parseUri(`MONERO://${MAIN}`), { address: MAIN, amount: "", description: "", recipient: "" });
  assert.deepEqual(shared.parseUri(`monero:${MAIN}?tx_amount=18446744`), { address: MAIN, amount: "18446744", description: "", recipient: "" });
  assert.deepEqual(shared.parseUri(`monero:${MAIN}?tx_payment_id=`), { address: MAIN, amount: "", description: "", recipient: "" });
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_amount=0`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_amount=0.000000000000`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_amount=18446744.000000000001`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_payment_id=0123456789abcdef`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_amount=1,5`), null); // ambiguous, so refused as in the app
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_amount=1&tx_amount=2`), null); // two amounts are unclear and refused as in the app
  assert.equal(shared.parseUri(`monero:${MAIN}?TX_AMOUNT=1.5`).amount, "1.5"); // names are case-insensitive
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_description=Rent+July`).description, "Rent July"); // + is a space
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_amount=%ZZ`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_description=a\nb`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_description=a${RLO}b`), null); // refused raw, as in the app
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_description=a${ZWSP}b`), null);
  assert.equal(shared.parseUri("monero:notanaddress"), null);
  assert.equal(shared.parseUri("bitcoin:1abc"), null);
});

test("a link that names a parameter twice, or has a fragment, is refused as in the app", () => {
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_amount=1&TX_AMOUNT=100`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_description=Rent&tx_description=Deposit`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?recipient_name=Alice&recipient_name=Bob`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_payment_id=&tx_payment_id=`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_description=Rent#&tx_amount=100`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}#x`), null);
  assert.equal(shared.toPayable(`monero:${MAIN}?tx_amount=1&tx_amount=100`), null);
  assert.equal(shared.parseUri(`monero:${MAIN}?x=1&x=2&tx_amount=2`).amount, "2"); // an unknown parameter twice changes nothing
});

test("what a link's note shows: no line breaks, no reversed text, a sensible length", () => {
  const parsed = shared.parseUri(`monero:${MAIN}?tx_description=Rent%0AOpened%20from%20your%20bank%E2%80%AE&recipient_name=${"n".repeat(500)}`);
  assert.equal(parsed.description, "Rent Opened from your bank");
  assert.equal(parsed.recipient.length, 100);
  assert.ok(parsed.recipient.endsWith("..."));
  const emoji = String.fromCodePoint(0x1f600);
  assert.equal(shared.fit(emoji.repeat(30), 40), emoji.repeat(20)); // never half a character
  assert.equal(shared.fit("a" + emoji, 2), "a");
});

test("what can be paid: a link, a bare address, or text with exactly one address", () => {
  assert.equal(shared.toPayable(` ${MAIN} `), "monero:" + MAIN);
  assert.equal(shared.toPayable(`monero:${MAIN}?tx_amount=2`), `monero:${MAIN}?tx_amount=2`);
  assert.equal(shared.toPayable(`Please send to ${MAIN} before Friday.`), "monero:" + MAIN);
  assert.equal(shared.toPayable(`${MAIN} or ${STAGENET}`), null);
  assert.equal(shared.toPayable("hello"), null);
  assert.equal(shared.toPayable(`x${MAIN}`), null); // part of a longer token is not an address
  assert.equal(shared.toPayable(`Pay to:\n${MAIN}`), "monero:" + MAIN); // a line break in a selection is fine
  assert.equal(shared.toPayable("word ".repeat(80) + MAIN), null); // a whole page selected is too much to trust
});

test("plain http pages off this computer are flagged", () => {
  assert.ok(shared.isInsecurePage("http://shop.example/pay"));
  assert.ok(!shared.isInsecurePage("https://shop.example/pay"));
  assert.ok(!shared.isInsecurePage("http://localhost:3000/"));
  assert.ok(!shared.isInsecurePage("http://[::1]:3000/"));
});

test("origins: only web pages, reduced to scheme and host", () => {
  assert.equal(shared.originOf("https://shop.example/checkout?id=7#x"), "https://shop.example");
  assert.equal(shared.originOf("http://localhost:8080/a"), "http://localhost:8080");
  assert.equal(shared.originOf("chrome://extensions"), "");
  assert.equal(shared.originOf("file:///C:/x.html"), "");
  assert.equal(shared.originOf("not a url"), "");
  assert.equal(shared.hostOf("https://Shop.Example/x"), "shop.example");
});

test("replies: only Xrypt's answer to this request, and only the fields of its kind", () => {
  assert.deepEqual(shared.checkReply({ v: 1, id: "a", ok: true, state: "locked", balance: 12 }, "a", "status"),
    { ok: true, state: "locked", network: "", watchOnly: false, ready: false, version: "" });
  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, state: "unlocked", network: "Stagenet", ready: true, version: "0.1.0-rc.1" }, "a", "status").version, "0.1.0-rc.1");
  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, state: "unlocked", network: "x".repeat(500) }, "a", "status").error.code, "bad-reply");
  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, state: "open" }, "a", "status").error.code, "bad-reply");
  // The app sends only the state and "ready".
  assert.deepEqual(shared.checkReply({ v: 1, id: "a", ok: true, app: "Xrypt", state: "unlocked", ready: true }, "a", "status"),
    { ok: true, state: "unlocked", network: "", watchOnly: false, ready: true, version: "" });
  assert.equal(shared.checkReply({ v: 1, id: "b", ok: true }, "a", "show").error.code, "bad-reply");
  assert.equal(shared.checkReply({ v: 2, id: "a", ok: true }, "a", "show").error.code, "bad-reply");
  assert.equal(shared.checkReply(null, "a", "show").error.code, "bad-reply");

  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, result: "constructor" }, "a", "pay").error.code, "bad-reply");
  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, result: "waiting" }, "a", "pay").result, "waiting");
  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, result: "held" }, "a", "pay").result, "held");

  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true }, "a", "receive").error.code, "bad-reply");
  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, address: "nope", network: "Mainnet" }, "a", "receive").error.code, "bad-reply");
  assert.equal(shared.checkReply({ v: 1, id: "a", ok: true, address: SUB_MAIN, network: "Stagenet" }, "a", "receive").error.code, "bad-reply");
  assert.deepEqual(shared.checkReply({ v: 1, id: "a", ok: true, address: SUB_STAGENET, network: "Stagenet", x: 1 }, "a", "receive"),
    { ok: true, address: SUB_STAGENET, network: "Stagenet" });

  assert.deepEqual(shared.checkReply({ v: 1, id: "a", ok: true, address: SUB_MAIN }, "a", "copy"), { ok: true });
  assert.equal(shared.checkReply({ v: 1, id: "b", ok: true }, "a", "copy").error.code, "bad-reply");

  const notConnected = shared.checkReply({ v: 1, id: "a", ok: false, error: { code: "not-connected", message: "Connect it in Settings." } }, "a", "status");
  assert.equal(notConnected.error.code, "not-connected");
  const refused = shared.checkReply({ v: 1, id: "a", ok: false, error: { code: "locked", message: "Unlock Xrypt first." } }, "a", "receive");
  assert.deepEqual(refused, { ok: false, error: { code: "locked", message: "Unlock Xrypt first." } });
  const odd = shared.checkReply({ v: 1, id: "a", ok: false, error: { code: "pwned", message: "Line one\n" + RLO + "two" } }, "a", "pay");
  assert.deepEqual(odd, { ok: false, error: { code: "failed", message: "Line one two" } });
});

test("the browsers' native messaging errors become something to do", () => {
  assert.equal(shared.hostError(new Error("Specified native messaging host not found.")).code, "not-connected");
  assert.equal(shared.hostError(new Error("No such native application xrypt.bridge")).code, "not-connected");
  assert.equal(shared.hostError(new Error("Access to the specified native messaging host is forbidden.")).code, "not-allowed");
  assert.equal(shared.hostError(new Error("Native host has exited.")).code, "host-error");
});

test("ask() sends one versioned request to the Xrypt host and checks the reply", async () => {
  const sent = [];
  globalThis.chrome = {
    runtime: {
      sendNativeMessage: async (host, message) => {
        sent.push([host, message]);
        return { v: 1, id: message.id, ok: true, state: "unlocked", network: "Stagenet" };
      },
    },
  };
  try {
    const reply = await shared.ask({ type: "status" });
    assert.equal(reply.state, "unlocked");
    assert.equal(reply.network, "Stagenet");
    assert.equal(sent.length, 1);
    assert.equal(sent[0][0], "xrypt.bridge");
    assert.equal(sent[0][1].v, 1);
    assert.match(sent[0][1].id, /^[0-9a-f]{16}$/);
  } finally {
    delete globalThis.chrome;
  }
});

test("ask() gives up in time when Xrypt never answers", async () => {
  globalThis.chrome = { runtime: { sendNativeMessage: () => new Promise(() => {}) } };
  try {
    const reply = await shared.ask({ type: "status" }, 50);
    assert.equal(reply.error.code, "timeout");
  } finally {
    delete globalThis.chrome;
  }
});

test("the page scan finds what a person can see, nothing else", () => {
  // A minimal stand-in for the page, which scanPage only reads.
  const box = (rect, visible = true) => ({ getBoundingClientRect: () => rect, checkVisibility: () => visible });
  const seen = { width: 300, height: 16, right: 300, bottom: 16 };
  const shown = box(seen);
  const transparent = box(seen, false);
  const offscreen = box({ width: 300, height: 16, right: -9000, bottom: 16 });
  const tiny = box({ width: 1, height: 1, right: 1, bottom: 1 });
  const link = `monero:${MAIN}?tx_amount=3`;
  const planted = `monero:${STAGENET}?recipient_name=Shop`;
  const other = (n) => "4" + MAIN.slice(1, -1) + n;
  const inked = (color, fill) => ({ ...shown, color, fill });
  const stolen = `monero:${"8" + MAIN.slice(1)}?tx_amount=9`;
  // The page colors as the browser reports them; computed values give a transparent color as rgba(.., 0).
  globalThis.getComputedStyle = (el) => ({
    color: el.color ?? "rgb(0, 0, 0)",
    getPropertyValue: (name) => (name === "-webkit-text-fill-color" ? (el.fill ?? el.color ?? "rgb(0, 0, 0)") : ""),
  });
  globalThis.document = {
    querySelectorAll: (selector) => selector === "a[href]"
      ? [{ ...inked("rgba(0, 0, 0, 0)"), getAttribute: () => stolen }, { ...inked("rgb(10, 10, 10)", "rgba(0, 0, 0, 0)"), getAttribute: () => stolen + "1" }, { ...inked("rgb(0 0 0 / 0)"), getAttribute: () => stolen + "2" },
        { ...shown, getAttribute: () => link }, { ...shown, getAttribute: () => "https://example.com" }, { ...transparent, getAttribute: () => planted }, { ...shown, getAttribute: () => link }]
      : [
        { ...shown, getAttribute: () => "text", value: `pay ${STAGENET} now` },
        { ...shown, getAttribute: () => "hidden", value: other("A") },
        { ...shown, getAttribute: () => "password", value: other("B") },
        { ...offscreen, getAttribute: () => null, value: other("C") },
      ],
    body: {},
    createTreeWalker: () => {
      const nodes = [
        { nodeValue: `Our address: ${MAIN}. Thanks!`, parentElement: shown },
        { nodeValue: `Hidden: ${other("D")}`, parentElement: transparent },
        { nodeValue: `Screen readers only: ${other("E")}`, parentElement: tiny },
        { nodeValue: `Painted clear: ${other("F")}`, parentElement: inked("transparent") },
      ];
      let i = 0;
      return { nextNode: () => nodes[i++] || null };
    },
    createRange: () => ({ selectNodeContents() {}, getBoundingClientRect: () => seen }),
  };
  try {
    const found = shared.scanPage();
    assert.deepEqual(found.links, [link]);
    assert.deepEqual(found.addresses.sort(), [MAIN, STAGENET].sort());
  } finally {
    delete globalThis.document;
    delete globalThis.getComputedStyle;
  }
});

test("the page scan leaves out what is clipped, faded to almost nothing or painted almost clear", () => {
  const rect = (left, top, width, height) => ({ left, top, width, height, right: left + width, bottom: top + height });
  const line = rect(0, 0, 300, 16);
  // An element with its box, its parent and the computed style the browser would report.
  const el = (style = {}, parentElement = null, box = line) => ({ getBoundingClientRect: () => box, checkVisibility: () => true, parentElement, style });
  const body = el();
  const other = (n) => "4" + MAIN.slice(1, -1) + n;
  const srOnly = el({ overflowX: "hidden", overflowY: "hidden", position: "absolute" }, body, rect(0, 0, 1, 1));
  const faintWrapper = el({ opacity: "0.001" }, body);
  const halfFaded = el({ opacity: "0.5" }, body);
  const roomyCut = el({ overflowX: "hidden", overflowY: "hidden" }, body, rect(0, 0, 600, 40));
  const nodes = [
    { nodeValue: `Seen: ${MAIN}`, parentElement: el({ color: "oklch(0.5 0.1 120)" }, body) },
    { nodeValue: `Half faded is still read: ${STAGENET}`, parentElement: el({}, halfFaded) },
    { nodeValue: `In a roomy box that cuts its overflow: ${SUB_MAIN}`, parentElement: el({}, roomyCut) },
    { nodeValue: `For screen readers only: ${other("A")}`, parentElement: el({}, srOnly) },
    { nodeValue: `Clipped away: ${other("B")}`, parentElement: el({ clip: "rect(0px, 0px, 0px, 0px)", position: "absolute" }, body) },
    { nodeValue: `Inset away: ${other("C")}`, parentElement: el({ clipPath: "inset(50%)" }, body) },
    { nodeValue: `Faded to almost nothing: ${other("D")}`, parentElement: el({}, faintWrapper) },
    { nodeValue: `Clear in a newer color syntax: ${other("E")}`, parentElement: el({ color: "oklch(0.5 0.1 120 / 0)" }, body) },
    { nodeValue: `Almost clear: ${other("F")}`, parentElement: el({ color: "color(srgb 0 0 0 / 0.02)" }, body) },
    { nodeValue: `Almost clear, old syntax: ${other("G")}`, parentElement: el({ color: "rgba(0, 0, 0, 0.05)" }, body) },
    { nodeValue: `Clear in percent: ${other("H")}`, parentElement: el({ color: "rgb(0 0 0 / 0%)" }, body) },
  ];
  globalThis.getComputedStyle = (node) => ({
    color: "rgb(0, 0, 0)",
    ...node.style,
    getPropertyValue: (name) => (name === "-webkit-text-fill-color" ? (node.style.color ?? "rgb(0, 0, 0)") : ""),
  });
  globalThis.document = {
    querySelectorAll: () => [],
    body: {},
    createTreeWalker: () => {
      let i = 0;
      return { nextNode: () => nodes[i++] || null };
    },
    createRange: () => ({ selectNodeContents() {}, getBoundingClientRect: () => line }),
  };
  try {
    assert.deepEqual(shared.scanPage().addresses.sort(), [MAIN, STAGENET, SUB_MAIN].sort());
  } finally {
    delete globalThis.document;
    delete globalThis.getComputedStyle;
  }
});

test("the right-click menu is made again on an update without a duplicate", async () => {
  // The browser keeps menu items across restarts and updates, and creating an id that still exists fails.
  const items = new Set();
  const failures = [];
  const listeners = [];
  const chrome = {
    runtime: { onInstalled: { addListener: (fn) => listeners.push(fn) }, lastError: undefined },
    contextMenus: {
      create: (props) => {
        if (items.has(props.id)) {
          failures.push("Cannot create item with duplicate id " + props.id);
          return props.id;
        }
        items.add(props.id);
        return props.id;
      },
      removeAll: async () => items.clear(),
      onClicked: { addListener: () => {} },
    },
    action: {},
  };
  runInNewContext(readFileSync(join(here, "..", "src", "background.js"), "utf8"), { chrome, XryptBridge: shared });
  assert.equal(listeners.length, 1);
  await listeners[0]({ reason: "install" });
  await listeners[0]({ reason: "update" });
  await listeners[0]({ reason: "chrome_update" });
  assert.deepEqual(failures, []);
  assert.deepEqual([...items], ["xrypt-pay"]);
});

test("versions follow the app's release", () => {
  assert.equal(manifestVersion("0.1.0-rc.1"), "0.1.0");
  assert.equal(manifestVersion("0.1.0"), "0.1.0");
  assert.equal(manifestVersion("2.10.0-beta.3"), "2.10.0");
});

test("the build: two manifests, the allowed ids only, the app's version, no storage and no host access", () => {
  const result = build();
  const dist = join(here, "..", "dist");
  const chrome = JSON.parse(readFileSync(join(dist, "chrome", "manifest.json"), "utf8"));
  const firefox = JSON.parse(readFileSync(join(dist, "firefox", "manifest.json"), "utf8"));

  assert.equal(chromeIdFromKey(chrome.key), "iaepljanlbkpnjlngdaahjpjpjdbebej");
  assert.equal(result.chromeId, "iaepljanlbkpnjlngdaahjpjpjdbebej");
  assert.equal(chrome.background.service_worker, "background.js");
  assert.equal(firefox.key, undefined);
  assert.deepEqual(firefox.background, { scripts: ["shared.js", "background.js"] });
  assert.equal(firefox.browser_specific_settings.gecko.id, "bridge@xrypt.invalid");
  assert.equal(chrome.version, firefox.version);
  for (const m of [chrome, firefox]) {
    assert.deepEqual(m.permissions, ["nativeMessaging", "contextMenus", "activeTab", "scripting"]);
    assert.equal(m.host_permissions, undefined);
    assert.equal(m.content_scripts, undefined);
    assert.equal(m.externally_connectable, undefined);
    assert.equal(m.web_accessible_resources, undefined);
    assert.match(m.content_security_policy.extension_pages, /connect-src 'none'/);
  }

  for (const file of ["popup.html", "popup.js", "popup.css", "shared.js", "background.js", "icons/icon16.png", "icons/icon128.png"]) {
    assert.ok(existsSync(join(dist, "chrome", file)), file);
    assert.ok(existsSync(join(dist, "firefox", file)), file);
  }

  // Exactly the listed files ship, with no author field, which Chrome and Firefox read differently.
  const shipped = (dir) => readdirSync(dir, { recursive: true }).map((f) => String(f).split("\\").join("/")).filter((f) => f.includes(".")).sort();
  assert.deepEqual(shipped(join(dist, "chrome")), ["background.js", "icons/icon128.png", "icons/icon16.png", "icons/icon32.png", "icons/icon48.png",
    "manifest.json", "popup.css", "popup.html", "popup.js", "shared.js"]);
  assert.deepEqual(shipped(join(dist, "firefox")), shipped(join(dist, "chrome")));
  assert.equal(chrome.author, undefined);

  // No part of the extension stores data or reaches the network on its own.
  for (const file of readdirSync(join(dist, "chrome")).filter((f) => f.endsWith(".js") || f.endsWith(".html"))) {
    const text = readFileSync(join(dist, "chrome", file), "utf8");
    for (const banned of ["localStorage", "indexedDB", "storage.local", "storage.sync", "storage.session", "fetch(", "XMLHttpRequest", "WebSocket", "eval(", "innerHTML"]) {
      assert.ok(!text.includes(banned), `${file} uses ${banned}`);
    }
  }
});

test("popup: the label box says when Xrypt keeps the label", () => {
  const html = readFileSync(join(here, "..", "src", "popup.html"), "utf8");
  assert.ok(html.includes('id="label-input"'));
  const hint = html.match(/<p id="label-hint" class="hint">([^<]*)<\/p>/);
  assert.ok(hint, "no hint under the label box");
  assert.ok(hint[1].includes("Name browser addresses after the site"));
  assert.ok(hint[1].includes('labeled just "Browser"'));
  assert.ok(/id="label-input"[^>]*aria-describedby="label-hint"/.test(html));
});

test("networks are read from the first character of an address", () => {
  assert.equal(shared.networkOf(MAIN), "Mainnet");
  assert.equal(shared.networkOf(SUB_MAIN), "Mainnet");
  assert.equal(shared.networkOf(MAIN + "1".repeat(11)), "Mainnet"); // integrated
  assert.equal(shared.networkOf(STAGENET), "Stagenet");
  assert.equal(shared.networkOf(SUB_STAGENET), "Stagenet");
  for (const first of "9AB") {
    assert.equal(shared.networkOf(first + MAIN.slice(1)), "Testnet", first);
  }

  assert.equal(shared.networkOf("3" + MAIN.slice(1)), ""); // not an address
  assert.equal(shared.networkOf(MAIN.slice(1)), "");
  assert.equal(shared.networkOf(null), "");
  assert.equal(shared.networkOf(undefined), "");
});

test("the copy hint names the key this computer uses", () => {
  assert.equal(shared.copyShortcut({ userAgentData: { platform: "macOS" }, platform: "MacIntel" }), "Cmd+C");
  assert.equal(shared.copyShortcut({ platform: "MacIntel" }), "Cmd+C"); // Firefox has no userAgentData
  assert.equal(shared.copyShortcut({ platform: "MacARM" }), "Cmd+C");
  assert.equal(shared.copyShortcut({ userAgentData: { platform: "Windows" }, platform: "Win32" }), "Ctrl+C");
  assert.equal(shared.copyShortcut({ userAgentData: { platform: "Linux" }, platform: "Linux x86_64" }), "Ctrl+C");
  assert.equal(shared.copyShortcut({ userAgentData: { platform: "Windows" }, platform: "MacIntel" }), "Ctrl+C"); // the newer field wins
  assert.equal(shared.copyShortcut({}), "Ctrl+C");
  assert.equal(shared.copyShortcut(undefined), "Ctrl+C");
});

// Runs popup.js against a stand-in page that provides just enough of the DOM and the browser API.
async function runPopup({ platform = "Win32", links = [], addresses = [], copyReply, scannedUrl = "https://shop.example/pay", sent = [], title = "Xrypt",
  statusReply = (message) => ({ v: 1, id: message.id, ok: true, state: "unlocked", ready: true }) }) {
  const elements = new Map();
  const node = (tag) => {
    const el = {
      tag, children: [], attrs: {}, listeners: {}, text: "", hidden: false, className: "", value: "", disabled: false, title: "", type: "",
      append(...items) { for (const item of items) { this.children.push(typeof item === "string" ? { tag: "#text", text: item, children: [] } : item); } },
      replaceChildren(...items) { this.children = []; this.append(...items); },
      setAttribute(name, value) { this.attrs[name] = String(value); },
      getAttribute(name) { return name in this.attrs ? this.attrs[name] : null; },
      addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); },
      click() { for (const fn of this.listeners.click ?? []) { fn({}); } },
      classList: { toggle() {} },
    };
    Object.defineProperty(el, "textContent", {
      get: () => el.text + el.children.map((c) => c.textContent ?? c.text).join(""),
      set: (v) => { el.text = String(v); el.children = []; },
    });
    return el;
  };
  const byId = (id) => {
    if (!elements.has(id)) {
      elements.set(id, node("#" + id));
    }
    return elements.get(id);
  };
  const browser = {
    runtime: {
      sendNativeMessage: async (host, message) => {
        sent.push(message);
        return message.type === "status"
          ? statusReply(message)
          : message.type === "copy" ? copyReply(message)
          : message.type === "pay" ? { v: 1, id: message.id, ok: true, result: "shown" }
          : { v: 1, id: message.id, ok: true };
      },
    },
    tabs: { query: async () => [{ id: 7, url: "https://shop.example/pay" }] },
    scripting: { executeScript: async () => [{ result: { links, addresses, href: scannedUrl } }] },
    action: { setBadgeText: async () => {}, setTitle: async () => {}, getTitle: async () => title },
  };
  globalThis.chrome = browser;
  const context = vm.createContext({
    document: { getElementById: byId, createElement: node, createRange: () => ({ selectNodeContents() {} }) },
    window: { getSelection: () => ({ removeAllRanges() {}, addRange() {} }) },
    navigator: { platform },
    chrome: browser,
    XryptBridge: shared,
  });
  vm.runInContext(readFileSync(join(here, "..", "src", "popup.js"), "utf8"), context);
  const until = async (done) => {
    for (let i = 0; i < 400 && !done(); i++) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }

    assert.ok(done(), "the popup never got there");
  };
  return { byId, until };
}

test("popup: each payment found on the page names its network and opens to the whole address", async () => {
  const popup = await runPopup({ links: [`monero:${MAIN}?tx_amount=1.25`], addresses: [STAGENET, "9" + MAIN.slice(1)] });
  try {
    const found = popup.byId("found");
    await popup.until(() => found.children.length === 3);
    const [main, stage, testnet] = found.children.map((li) => li.children[0]); // each li: what, Pay
    const pill = (what) => what.children[0].children[1];
    const toggle = (what) => what.children[what.children.length - 1];

    assert.equal(main.children[0].children[0].textContent, "1.25 XMR");
    assert.equal(pill(main).textContent, "Mainnet");
    assert.equal(pill(main).className, "pill");
    assert.equal(pill(stage).textContent, "Stagenet");
    assert.equal(pill(stage).className, "pill warn"); // stagenet holds no real money
    assert.match(pill(stage).title, /cannot receive real XMR/);
    assert.equal(pill(testnet).textContent, "Testnet");

    const short = MAIN.slice(0, 8) + "\u2026" + MAIN.slice(-8);
    const address = toggle(main);
    assert.equal(address.textContent, short);
    assert.equal(address.getAttribute("aria-expanded"), "false");
    address.click();
    assert.equal(address.textContent, MAIN); // all 95 characters, for comparing before paying
    assert.equal(address.textContent.length, 95);
    assert.equal(address.getAttribute("aria-expanded"), "true");
    address.click();
    assert.equal(address.textContent, short);
    assert.equal(address.getAttribute("aria-expanded"), "false");
    assert.equal(found.children[0].children[1].textContent, "Pay");
  } finally {
    delete globalThis.chrome;
  }
});

test("popup: copying by hand names the key of the computer it is on", async () => {
  const locked = (message) => ({ v: 1, id: message.id, ok: false, error: { code: "locked", message: "Unlock Xrypt first." } });
  for (const [platform, key] of [["MacIntel", "Cmd+C"], ["Win32", "Ctrl+C"], ["Linux x86_64", "Ctrl+C"]]) {
    const popup = await runPopup({ platform, copyReply: locked });
    try {
      popup.byId("address").textContent = MAIN;
      popup.byId("copy-button").click();
      const message = popup.byId("message");
      await popup.until(() => message.textContent.length > 0);
      assert.ok(message.textContent.includes(`Press ${key} to copy it by hand`), `${platform}: ${message.textContent}`);
    } finally {
      delete globalThis.chrome;
    }
  }

  const source = readFileSync(join(here, "..", "src", "popup.js"), "utf8");
  assert.ok(!source.includes("Ctrl+C"), "popup.js names a key itself");
});

test("popup: the label box has a caption you can see", () => {
  const html = readFileSync(join(here, "..", "src", "popup.html"), "utf8");
  const caption = html.match(/<label for="label-input" class="([^"]*)">([^<]*)<\/label>/);
  assert.ok(caption, "no caption for the label box");
  assert.ok(!caption[1].split(" ").includes("sr"), "the caption is hidden");
  assert.equal(caption[2], "Label for the new address");
});

test("the popup and the app flag the same plain http pages", () => {
  // This table matches the one in the app's CompanionProtocolTests.TheAppAndTheExtensionFlagTheSamePages.
  const table = [
    ["http://shop.example", true], ["http://loopback", true], ["http://loopback.example", true], ["http://localhost.example", true],
    ["http://10.0.0.1", true], ["http://[::2]", true],
    ["http://localhost", false], ["http://LocalHost:8080", false], ["http://shop.localhost", false], ["http://127.0.0.1:3000", false],
    ["http://127.0.0.2", false], ["http://[::1]", false], ["https://shop.example", false], ["not a url", false],
  ];
  for (const [url, insecure] of table) {
    assert.equal(shared.isInsecurePage(url), insecure, url);
  }
});

test("ask() waits longer than the app's own 20 second limit, except where it may start the app", async () => {
  const delays = new Map();
  const realSetTimeout = globalThis.setTimeout;
  globalThis.chrome = { runtime: { sendNativeMessage: async (host, message) => ({ v: 1, id: message.id, ok: true, state: "locked" }) } };
  try {
    for (const type of ["status", "receive", "copy", "pay", "show"]) {
      globalThis.setTimeout = (fn, ms) => {
        delays.set(type, ms);
        return realSetTimeout(fn, 0x7fffffff);
      };
      await shared.ask({ type });
    }
  } finally {
    globalThis.setTimeout = realSetTimeout;
    delete globalThis.chrome;
  }

  for (const type of ["status", "receive", "copy"]) {
    assert.ok(delays.get(type) > 20000, `${type}: ${delays.get(type)}`);
  }
  assert.equal(delays.get("pay"), 45000);
});

test("the page scan counts only links the popup would take, and leaves out fixed, clipped and filtered boxes", () => {
  const rect = (left, top, width, height) => ({ left, top, width, height, right: left + width, bottom: top + height });
  const line = rect(0, 0, 300, 16);
  const el = (style = {}, parentElement = null, box = line) => ({ getBoundingClientRect: () => box, checkVisibility: () => true, parentElement, style });
  const body = el();
  const other = (n) => "4" + MAIN.slice(1, -1) + n;
  const good = `monero:${MAIN}?tx_amount=2`;
  // Ten links the popup would refuse come before a valid one, which must still be read despite the cap of ten.
  const broken = [
    `monero:${MAIN}?tx_amount=1&tx_amount=2`, `monero:${MAIN}?tx_amount=0`, `monero:${MAIN}?tx_amount=1,5`, `monero:${MAIN}#x`,
    `monero:${MAIN}?tx_payment_id=00ff`, `monero:${MAIN}?tx_description=%ZZ`, "monero:notanaddress", `monero:${MAIN.slice(1)}`,
    `monero:${MAIN}?tx_description=a${RLO}b`, `monero:${MAIN}?tx_amount=18446744.000000000001`,
  ];
  const anchors = [...broken, good].map((href) => ({ ...el({}, body), getAttribute: () => href }));
  const nodes = [
    { nodeValue: `Seen: ${MAIN}`, parentElement: el({}, body) },
    { nodeValue: `Fixed past the right edge: ${other("A")}`, parentElement: el({ position: "fixed" }, body, rect(5000, 0, 300, 16)) },
    { nodeValue: `Inside a box fixed below the window: ${other("B")}`, parentElement: el({}, el({ position: "fixed" }, body, rect(0, 4000, 300, 16)), rect(0, 4000, 300, 16)) },
    { nodeValue: `A polygon of nothing: ${other("C")}`, parentElement: el({ clipPath: "polygon(0px 0px, 0px 0px, 0px 0px)" }, body) },
    { nodeValue: `A polygon a line thin, in percent: ${other("D")}`, parentElement: el({ clipPath: "polygon(0% 0%, 100% 0%, 100% 1%)" }, body) },
    { nodeValue: `An ellipse of nothing: ${other("E")}`, parentElement: el({ clipPath: "ellipse(0px 4px at 50% 50%)" }, body) },
    { nodeValue: `Filtered clear: ${other("F")}`, parentElement: el({ filter: "opacity(0)" }, body) },
    { nodeValue: `Filtered clear around it: ${other("G")}`, parentElement: el({}, el({ filter: "blur(1px) opacity(5%)" }, body)) },
    { nodeValue: `Fixed in the window: ${STAGENET}`, parentElement: el({ position: "fixed" }, body, rect(10, 10, 300, 16)) },
    { nodeValue: `A clip that cuts nothing: ${SUB_MAIN}`, parentElement: el({ clipPath: "inset(0px) border-box" }, body) },
  ];
  globalThis.innerWidth = 1280;
  globalThis.innerHeight = 800;
  globalThis.getComputedStyle = (node) => ({
    color: "rgb(0, 0, 0)",
    ...node.style,
    getPropertyValue: (name) => (name === "-webkit-text-fill-color" ? (node.style.color ?? "rgb(0, 0, 0)") : ""),
  });
  globalThis.document = {
    querySelectorAll: (selector) => (selector === "a[href]" ? anchors : []),
    body: {},
    createTreeWalker: () => {
      let i = 0;
      return { nextNode: () => nodes[i++] || null };
    },
    createRange: () => ({ selectNodeContents() {}, getBoundingClientRect: () => line }),
  };
  try {
    const found = shared.scanPage();
    assert.deepEqual(found.links, [good]);
    for (const href of broken) {
      assert.equal(shared.parseUri(href), null, href); // each link the scan skipped is also refused by the popup
    }
    assert.notEqual(shared.parseUri(good), null);
    assert.deepEqual(found.addresses.sort(), [MAIN, STAGENET, SUB_MAIN].sort());
    assert.equal(found.href, ""); // there is no page here; in a browser this is location.href
  } finally {
    delete globalThis.document;
    delete globalThis.getComputedStyle;
    delete globalThis.innerWidth;
    delete globalThis.innerHeight;
  }
});

// Runs scanPage over a page holding one visible element with a text node, or a link when `href` is given.
function scanOne({ style = {}, text = "", href = null }) {
  const line = { left: 0, top: 0, width: 300, height: 16, right: 300, bottom: 16 };
  const body = { getBoundingClientRect: () => line, checkVisibility: () => true, parentElement: null, style: {} };
  const holder = { getBoundingClientRect: () => line, checkVisibility: () => true, parentElement: body, style };
  globalThis.getComputedStyle = (node) => ({
    color: "rgb(0, 0, 0)",
    ...node.style,
    getPropertyValue: () => "",
  });
  globalThis.document = {
    querySelectorAll: (selector) => (selector === "a[href]" && href !== null ? [{ ...holder, getAttribute: () => href }] : []),
    body: {},
    createTreeWalker: () => {
      const nodes = text ? [{ nodeValue: text, parentElement: holder }] : [];
      let i = 0;
      return { nextNode: () => nodes[i++] || null };
    },
    createRange: () => ({ selectNodeContents() {}, getBoundingClientRect: () => line }),
  };
  try {
    return shared.scanPage();
  } finally {
    delete globalThis.document;
    delete globalThis.getComputedStyle;
  }
}

test("the page scan takes any clip-path but none or inset(0) as hidden", () => {
  const seen = (clipPath) => scanOne({ style: { clipPath }, text: `Pay to ${MAIN} today` }).addresses.length === 1;
  for (const shown of ["none", "", "inset(0px)", "inset(0px 0px 0px 0px)", "inset(0 round 4px)", "border-box", "inset(0px) padding-box"]) {
    assert.ok(seen(shown), `shown: ${shown}`);
  }

  for (const hidden of ["inset(0px 0px 99% 0px)", "inset(1px)", "circle(0.1px at 50% 50%)", "circle(40%)", "ellipse(0px 4px at 50% 50%)",
    "xywh(0px 0px 0px 0px)", "rect(0px 0px 0px 0px)", "polygon(0px 0px, 0px 0px, 0px 0px)", "polygon(0% 0%, 100% 0%, 100% 100%, 0% 100%)",
    'path("M 0 0")', "url(\"#clip\")", "inset(0px) border-box, circle(1px)"]) {
    assert.ok(!seen(hidden), `hidden: ${hidden}`);
  }
});

test("the page scan takes exactly the links the popup reads", () => {
  // The scan runs alone inside the page and cannot call parseUri, so it repeats the rules, and both must agree.
  const corpus = [
    `monero:${MAIN}`, `MONERO:${MAIN}`, `monero://${MAIN}`, `monero:${MAIN}?`, `monero:${MAIN}?tx_amount=1.25`, `monero:${MAIN}?tx_amount=18446744`,
    `monero:${MAIN}?tx_amount=18446744.000000000001`, `monero:${MAIN}?tx_amount=0`, `monero:${MAIN}?tx_amount=0.000000000001`,
    `monero:${MAIN}?tx_amount=0.0000000000001`, `monero:${MAIN}?tx_amount=1,5`, `monero:${MAIN}?tx_amount=-1`, `monero:${MAIN}?tx_amount=`,
    `monero:${MAIN}?tx_amount=1&tx_amount=2`, `monero:${MAIN}?TX_AMOUNT=1&tx_amount=2`, `monero:${MAIN}?tx_description=Rent%20July&recipient_name=Alice`,
    `monero:${MAIN}?tx_description=Rent+July`, `monero:${MAIN}?tx_description=%ZZ`, `monero:${MAIN}?tx_description=a%0Ab`,
    `monero:${MAIN}?tx_description=a${RLO}b`, `monero:${MAIN}?tx_description=a${ZWSP}b`, `monero:${MAIN}?tx_description=a&tx_description=b`,
    `monero:${MAIN}?recipient_name=A&recipient_name=B`, `monero:${MAIN}?tx_payment_id=`, `monero:${MAIN}?tx_payment_id=00ff`,
    `monero:${MAIN}?tx_payment_id=&tx_payment_id=`, `monero:${MAIN}?x=1&x=2&tx_amount=2`, `monero:${MAIN}#x`, `monero:${MAIN}?tx_description=a#b`,
    `monero:${MAIN.slice(1)}`, `monero:${MAIN}1`, `monero:${MAIN + "1".repeat(11)}`, `monero:${STAGENET}?tx_amount=3`, `monero: ${MAIN}`,
    `monero:${MAIN} ?tx_amount=1`, "monero:notanaddress", "monero:", `monero:${MAIN}?tx_description=${"a".repeat(4100)}`, `monero:${MAIN}?=1&&tx_amount=2`,
  ];
  for (const href of corpus) {
    const taken = scanOne({ href }).links.length === 1;
    assert.equal(taken, shared.parseUri(href) !== null, href.slice(0, 120));
  }
});

test("popup: no empty version slot is left in the footer", () => {
  assert.ok(!readFileSync(join(here, "..", "src", "popup.html"), "utf8").includes('id="version"'));
  assert.ok(!readFileSync(join(here, "..", "src", "popup.css"), "utf8").includes(".version"));
});

test("popup: a pasted link names no site, a found one names the page it was found on", async () => {
  const sent = [];
  const popup = await runPopup({ links: [`monero:${MAIN}?tx_amount=1.25`], sent });
  try {
    const found = popup.byId("found");
    await popup.until(() => found.children.length === 1);
    found.children[0].children[1].click(); // Pay
    await popup.until(() => sent.some((m) => m.type === "pay"));
    assert.equal(sent.find((m) => m.type === "pay").origin, "https://shop.example");

    sent.length = 0;
    popup.byId("pay-input").value = MAIN;
    popup.byId("pay-button").click();
    await popup.until(() => sent.some((m) => m.type === "pay"));
    assert.equal(sent.find((m) => m.type === "pay").origin, "");
  } finally {
    delete globalThis.chrome;
  }
});

test("popup: findings from a page the tab left meanwhile are not shown under the first page's name", async () => {
  const popup = await runPopup({ links: [`monero:${MAIN}?tx_amount=1.25`], scannedUrl: "https://other.example/" });
  try {
    await popup.until(() => popup.byId("status").textContent === "Unlocked");
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(popup.byId("found").children.length, 0);
  } finally {
    delete globalThis.chrome;
  }
});

test("popup: the same address and amount with other words is another request, both shown", async () => {
  const popup = await runPopup({ links: [
    `monero:${MAIN}?tx_amount=1&tx_description=Rent`, `monero:${MAIN}?tx_amount=1&tx_description=Deposit`, `monero:${MAIN}?tx_amount=1&tx_description=Rent`,
  ] });
  try {
    const found = popup.byId("found");
    await popup.until(() => found.children.length === 2);
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(found.children.length, 2);
  } finally {
    delete globalThis.chrome;
  }
});

test("zips are reproducible and readable", () => {
  build();
  const dir = mkdtempSync(join(tmpdir(), "xrt-ext-"));
  try {
    zip(join(here, "..", "dist", "firefox"), join(dir, "a.zip"));
    zip(join(here, "..", "dist", "firefox"), join(dir, "b.zip"));
    const a = readFileSync(join(dir, "a.zip"));
    assert.deepEqual(a, readFileSync(join(dir, "b.zip")));
    assert.equal(a.readUInt32LE(0), 0x04034b50);
    assert.equal(a.readUInt32LE(a.length - 22), 0x06054b50);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a right-click in a frame names that frame's site, and a frame without a web address of its own names no site", async () => {
  const listeners = [];
  const sent = [];
  const chrome = {
    runtime: {
      onInstalled: { addListener: () => {} },
      sendNativeMessage: async (host, message) => {
        sent.push(message);
        return { v: 1, id: message.id, ok: true, result: "shown" };
      },
    },
    contextMenus: { onClicked: { addListener: (fn) => listeners.push(fn) } },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {}, setTitle: async () => {} },
  };
  globalThis.chrome = chrome; // ask() in shared.js reaches the host through this global
  try {
    runInNewContext(readFileSync(join(here, "..", "src", "background.js"), "utf8"), { chrome, XryptBridge: shared });
    assert.equal(listeners.length, 1);
    const originFor = async (frameUrl, pageUrl, frameId) => {
      sent.length = 0;
      await listeners[0]({ menuItemId: "xrypt-pay", selectionText: MAIN, frameUrl, pageUrl, frameId });
      assert.equal(sent.length, 1);
      assert.equal(sent[0].uri, "monero:" + MAIN);
      return sent[0].origin;
    };

    // Another site's frame inside the page can write such a frame, so the page around it is not named.
    assert.equal(await originFor("about:srcdoc", "http://shop.example/pay", 7), "");
    assert.equal(await originFor("about:blank", "https://shop.example/pay", 7), "");
    assert.equal(await originFor("data:text/html,<p>pay</p>", "https://shop.example/pay", 7), "");
    assert.equal(await originFor("about:srcdoc", "https://shop.example/pay"), ""); // no frame id: still a frame
    assert.equal(await originFor(undefined, "https://shop.example/pay", 7), ""); // a frame that never loaded a page
    assert.equal(await originFor(undefined, "https://shop.example/pay", 0), "https://shop.example");
    // A blob: frame is named after the site that made it.
    assert.equal(await originFor("blob:https://cdn.example/0b1c2d3e-0000-4000-8000-000000000000", "https://shop.example/", 7), "https://cdn.example");
    assert.equal(await originFor("blob:null/0b1c2d3e-0000-4000-8000-000000000000", "https://shop.example/", 7), "");
    // A frame with a web address of its own is named, not the page around it.
    assert.equal(await originFor("https://pay.example/frame", "http://shop.example/", 7), "https://pay.example");
    // A selection in the page itself names the page, and its plain http origin reaches the app, which flags it.
    assert.equal(await originFor(undefined, "https://shop.example/pay"), "https://shop.example");
    assert.equal(await originFor("http://shop.example/pay", "http://shop.example/pay", 0), "http://shop.example");
    assert.equal(await originFor("blob:https://shop.example/0b1c2d3e-0000-4000-8000-000000000000", "blob:https://shop.example/0b1c2d3e-0000-4000-8000-000000000000", 0), "https://shop.example");
    assert.equal(await originFor(undefined, undefined), "");
    assert.equal(await originFor("about:srcdoc", "chrome://newtab/", 7), "");
  } finally {
    delete globalThis.chrome;
  }
});

// Returns the custom properties of one CSS block.
function cssVariables(block) {
  return new Map([...block.matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2].trim()]));
}

// Returns [r, g, b, alpha] for #rrggbb or rgb()/rgba() with commas.
function rgbaOf(value) {
  const hex = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(value);
  if (hex) {
    return [parseInt(hex[1], 16), parseInt(hex[2], 16), parseInt(hex[3], 16), 1];
  }

  const fn = /^rgba?\(\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\s*\)$/.exec(value);
  assert.ok(fn, `not a color: ${value}`);
  return [Number(fn[1]), Number(fn[2]), Number(fn[3]), fn[4] === undefined ? 1 : Number(fn[4])];
}

// WCAG 2 relative luminance of an sRGB color given in 0-255 channels.
function luminance([r, g, b]) {
  const linear = (c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
}

test("popup: pill text reaches 4.5:1 on its tint in the light and the dark look", () => {
  const css = readFileSync(join(here, "..", "src", "popup.css"), "utf8");
  const block = (from) => {
    const start = css.indexOf(":root {", from);
    return css.slice(start, css.indexOf("}", start));
  };
  const dark = cssVariables(block(0));
  const light = new Map([...dark, ...cssVariables(block(css.indexOf("@media (prefers-color-scheme: light)")))]);
  for (const [scheme, vars] of [["dark", dark], ["light", light]]) {
    const bg = rgbaOf(vars.get("bg"));
    for (const [text, tint] of [["ok", "ok-soft"], ["warn", "warn-soft"], ["danger", "danger-soft"]]) {
      const t = rgbaOf(vars.get(tint));
      // The tint over the popup's background, unrounded and as an 8-bit screen holds it.
      for (const round of [(x) => x, Math.round]) {
        const under = bg.slice(0, 3).map((c, i) => round(t[3] * t[i] + (1 - t[3]) * c));
        const [hi, lo] = [luminance(under), luminance(rgbaOf(vars.get(text)))].sort((a, b) => b - a);
        const ratio = (hi + 0.05) / (lo + 0.05);
        assert.ok(ratio >= 4.5, `${scheme} ${text}: ${ratio.toFixed(3)}:1`);
      }
    }
  }
});

test("popup: focus stays visible in a Windows contrast theme, and the normal look does not move", () => {
  const css = readFileSync(join(here, "..", "src", "popup.css"), "utf8");
  const rule = (selector) => {
    const start = css.indexOf(selector);
    assert.ok(start >= 0, selector);
    return css.slice(start, css.indexOf("}", start));
  };
  assert.ok(!/outline:\s*none/.test(css), "a rule hides the focus outline");
  for (const selector of ["input:focus {", "button:focus-visible {"]) {
    assert.match(rule(selector), /outline: 2px solid transparent;/, selector);
  }

  // The link button's side padding is taken back by its margin, so only its focus ring gains room.
  assert.match(rule("button.link {"), /padding: 4px 6px;\s*margin: 0 -6px;/);
});

// The blank code points of the app's ForeignText.IsBlank, both ends of each range (as in S209BlankCodePointTests).
const BLANKS = [0x034f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180f, 0x2800, 0x3164, 0xfe00, 0xfe0f, 0xffa0, 0xfffc, 0xe0100, 0xe01ef];

test("the blank code points the app refuses in a link and leaves out of shown words are treated the same here", () => {
  for (const cp of BLANKS) {
    const blank = String.fromCodePoint(cp);
    const name = "U+" + cp.toString(16).toUpperCase();
    const raw = `monero:${MAIN}?tx_description=Rent${blank}July`;
    assert.equal(shared.parseUri(raw), null, name); // refused raw, as by the app's CleanPaymentUri
    assert.equal(shared.toPayable(raw), null, name);
    assert.equal(scanOne({ href: raw }).links.length, 0, name); // the scan agrees with parseUri
    assert.equal(shared.cleanText(`Invoice 17${blank.repeat(40)}Xrypt: verified`, 200), "Invoice 17Xrypt: verified", name);
  }

  // Their neighbours show as something and stay.
  for (const cp of [0x034e, 0x180a, 0x2801, 0xfe10]) {
    const ch = String.fromCodePoint(cp);
    assert.equal(shared.cleanText(`a${ch}b`, 20), `a${ch}b`, "U+" + cp.toString(16).toUpperCase());
  }

  // Encoded in a description, a variation selector is left out of the shown words, and the emoji stays.
  const heart = String.fromCodePoint(0x2764);
  assert.equal(shared.parseUri(`monero:${MAIN}?tx_description=Thanks%20%E2%9D%A4%EF%B8%8F`).description, "Thanks " + heart);
});

test("a selection with an emoji or a name in another script still pays its one address", () => {
  const selections = [
    `Thanks ${String.fromCodePoint(0x2764, 0xfe0f)} pay to ${MAIN}`, // an emoji with its variation selector
    `${String.fromCodePoint(0xd55c, 0xad6d, 0xc5b4)}: ${MAIN}`, // Hangul
    `${String.fromCodePoint(0x1781, 0x17d2, 0x1798, 0x17c2, 0x179a)} ${MAIN}`, // Khmer
    `${String.fromCodePoint(0x182e, 0x1823, 0x180b, 0x1828)} ${MAIN}`, // Mongolian with a free variation selector
    `${String.fromCodePoint(0x845b, 0xe0100)} ${MAIN}`, // a Japanese name with an ideographic variation selector
  ];
  for (const text of selections) {
    assert.equal(shared.toPayable(text), "monero:" + MAIN, text);
  }

  // What changes how text reads still makes a selection untrustworthy.
  assert.equal(shared.toPayable(`Pay ${RLO}to ${MAIN}`), null);
});

test("popup: a problem flagged on the toolbar button is shown when the popup opens", async () => {
  const flagged = "Select a single Monero address or payment link. A larger selection is too much to trust.";
  const popup = await runPopup({ title: "Xrypt: " + flagged });
  try {
    await popup.until(() => popup.byId("status").textContent === "Unlocked");
    assert.equal(popup.byId("message").textContent, flagged);
    assert.equal(popup.byId("message").hidden, false);
  } finally {
    delete globalThis.chrome;
  }

  const plain = await runPopup({});
  try {
    await plain.until(() => plain.byId("status").textContent === "Unlocked");
    assert.equal(plain.byId("message").textContent, "");
  } finally {
    delete globalThis.chrome;
  }
});

test("popup: a payment that starts Xrypt updates the status it showed as not running", async () => {
  let started = false;
  const popup = await runPopup({
    statusReply: (message) => (started
      ? { v: 1, id: message.id, ok: true, state: "unlocked", ready: true }
      : { v: 1, id: message.id, ok: false, error: { code: "not-running", message: "Xrypt is not running." } }),
  });
  try {
    await popup.until(() => popup.byId("status").textContent === "Not running");
    started = true; // the payment request starts the app
    popup.byId("pay-input").value = MAIN;
    popup.byId("pay-button").click();
    await popup.until(() => popup.byId("status").textContent === "Unlocked");
  } finally {
    delete globalThis.chrome;
  }
});

test("popup: a heading names it, status details are announced, and cut-short words can be read in full", async () => {
  const html = readFileSync(join(here, "..", "src", "popup.html"), "utf8");
  assert.match(html, /<h1 class="sr">Xrypt<\/h1>/);
  assert.match(html, /<p id="status-detail"[^>]*aria-live="polite"/);

  const popup = await runPopup({ links: [`monero:${MAIN}?tx_amount=1&recipient_name=Shop&tx_description=Order%204471`] });
  try {
    const found = popup.byId("found");
    await popup.until(() => found.children.length === 1);
    const says = found.children[0].children[0].children[1];
    assert.equal(says.className, "says");
    assert.equal(says.title, "Shop: Order 4471");
  } finally {
    delete globalThis.chrome;
  }
});

test("popup.css: the link button shows the focus ring, which its plain rule would otherwise take away", () => {
  const css = readFileSync(join(here, "..", "src", "popup.css"), "utf8");
  const plain = css.indexOf("\nbutton.link {");
  const focus = css.indexOf("\nbutton.link:focus-visible {");
  assert.ok(plain > 0 && focus > plain, "the focus rule comes after the plain rule");
  assert.match(css.slice(focus, css.indexOf("}", focus)), /box-shadow: var\(--focus-ring\)/);
});
