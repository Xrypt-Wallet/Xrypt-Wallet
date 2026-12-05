// Code shared by the Xrypt Browser link popup and background. It is a classic script without modules, so it
// loads the same way in Chrome's service worker, Firefox's background page, the popup and the Node tests. It
// stores nothing (no storage, no keys, no balances). Every message to Xrypt goes through the browser's native
// messaging, and every reply is checked before anything is displayed.
(function (root) {
  "use strict";

  const HOST = "xrypt.bridge";
  const PROTOCOL_VERSION = 1;
  const BASE58 = "1-9A-HJ-NP-Za-km-z";

  // A standard address or subaddress (95 characters) or an integrated address (106) on any network: 4 and 8
  // for mainnet, 5 and 7 for stagenet, 9, A and B for testnet. Only the shape is checked here; Xrypt checks the rest.
  const ADDRESS = new RegExp(`^[45789AB][${BASE58}]{94}(?:[${BASE58}]{11})?$`);
  const ADDRESS_IN_TEXT = new RegExp(`(?<![${BASE58}])[45789AB][${BASE58}]{94}(?:[${BASE58}]{11})?(?![${BASE58}])`, "g");
  const MAX_URI = 4096;

  // A longer selection is not "an address" but most of a page, with whatever that page hides.
  const MAX_SELECTION = 300;

  // Characters Xrypt refuses in a link and removes from displayed text, by the same rule as the app: control and
  // format characters (line breaks, overrides that reverse text, invisible joiners), line and paragraph
  // separators, private-use, unassigned and broken (lone surrogate) characters, and the code points of other kinds
  // that show as nothing (ForeignText.IsBlank): the combining grapheme joiner, the Hangul and halfwidth fillers, the
  // Khmer inherent vowels, the Mongolian and other variation selectors, the Braille blank and the object replacement.
  const HIDDEN = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}\u{34F}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}-\u{180F}\u{2800}\u{3164}\u{FE00}-\u{FE0F}\u{FFA0}\u{FFFC}\u{E0100}-\u{E01EF}]/u;
  const HIDDEN_ALL = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}\u{34F}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}-\u{180F}\u{2800}\u{3164}\u{FE00}-\u{FE0F}\u{FFA0}\u{FFFC}\u{E0100}-\u{E01EF}]/gu;

  // A selection is only searched for one address and its text is never sent, so there only the characters that
  // change how text reads count. An emoji's variation selector or a Mongolian or Japanese name stays selectable.
  const CONTROL = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}]/u;

  // The complete set of values a reply may carry.
  const ERROR_CODES = new Set(["bad-request", "too-large", "unsupported-version", "unknown-type", "not-running", "no-vault",
    "locked", "not-ready", "busy", "watch-only", "too-many", "failed", "not-connected"]);
  const STATES = new Set(["unlocked", "locked", "setup"]);
  const RESULTS = new Set(["shown", "after-unlock", "waiting", "held"]);
  // Each network with the first characters of its addresses; a private test chain uses the mainnet ones.
  const NETWORKS = new Map([["Mainnet", "48"], ["Regtest", "48"], ["Stagenet", "57"], ["Testnet", "9AB"]]);

  // Request time limits. A payment or "show" may need to start Xrypt first. Other requests wait longer than the
  // app's own 20 second limit, so the app's answer (a new address, or its timeout refusal) arrives rather than a
  // guess made while the app may still be creating the address.
  const TIMEOUTS = new Map([["pay", 45000], ["show", 45000]]);
  const DEFAULT_TIMEOUT = 25000;

  function api() {
    return root.browser ?? root.chrome;
  }

  function newId() {
    const bytes = new Uint8Array(8);
    root.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function isAddress(text) {
    return typeof text === "string" && ADDRESS.test(text);
  }

  // Returns the network of an address from its first character, or "" for anything that is not an address. A
  // private test chain uses the mainnet characters, so an address alone cannot tell it from Mainnet.
  function networkOf(address) {
    if (!isAddress(address)) {
      return "";
    }

    for (const name of ["Mainnet", "Stagenet", "Testnet"]) {
      if (NETWORKS.get(name).includes(address[0])) {
        return name;
      }
    }

    return "";
  }

  // Returns the copy shortcut for this computer, named in a hint: Cmd+C on a Mac, Ctrl+C elsewhere.
  function copyShortcut(nav) {
    const platform = (nav && ((nav.userAgentData && nav.userAgentData.platform) || nav.platform)) || "";
    return /^mac/i.test(platform) ? "Cmd+C" : "Ctrl+C";
  }

  function isMoneroUri(text) {
    return typeof text === "string" && /^monero:/i.test(text.trim());
  }

  // Cuts text to at most `max` UTF-16 units without splitting a character.
  function fit(text, max) {
    let out = "";
    for (const ch of String(text ?? "")) {
      if (out.length + ch.length > max) {
        break;
      }
      out += ch;
    }
    return out;
  }

  // Prepares text from a link, a page or a reply for display: each whitespace run becomes one space, hidden
  // characters are removed, and the result is cut between characters to at most `max` UTF-16 units, ending in "...".
  function cleanText(text, max) {
    const flat = String(text ?? "").replace(/\s+/gu, " ").replace(HIDDEN_ALL, "").replace(/ {2,}/g, " ").trim();
    return flat.length <= max ? flat : fit(flat, max - 3).trimEnd() + "...";
  }

  // The parameters read from a link. A repeated one, or a fragment (a raw "#"), makes the link ambiguous because
  // other readers take the first amount or cut the link at the "#", so such a link is refused, as in the app.
  const READ_PARAMETERS = new Set(["tx_amount", "tx_description", "recipient_name", "tx_payment_id"]);

  // Returns the displayable parts of a monero: link, or null when the text is not exactly one such link.
  function parseUri(text) {
    if (!isMoneroUri(text)) {
      return null;
    }

    const t = text.trim();
    if (t.length > MAX_URI || HIDDEN.test(t) || t.includes("#")) {
      return null;
    }

    let rest = t.slice("monero:".length);
    if (rest.startsWith("//")) {
      rest = rest.slice(2);
    }

    const q = rest.indexOf("?");
    const address = (q < 0 ? rest : rest.slice(0, q)).trim();
    if (!isAddress(address)) {
      return null;
    }

    const out = { address, amount: "", description: "", recipient: "" };
    if (q >= 0) {
      const named = new Set();
      for (const pair of rest.slice(q + 1).split("&")) {
        const eq = pair.indexOf("=");
        const name = (eq < 0 ? pair : pair.slice(0, eq)).trim().toLowerCase();
        if (READ_PARAMETERS.has(name)) {
          if (named.has(name)) {
            return null;
          }
          named.add(name);
        }
        let value = "";
        try {
          value = eq < 0 ? "" : decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, " ")).trim();
        } catch {
          return null;
        }

        if (name === "tx_amount") {
          if (!/^[0-9]{1,8}(\.[0-9]{1,12})?$/.test(value)) {
            return null;
          }

          const [whole, frac = ""] = value.split(".");
          const atomic = BigInt(whole) * 1_000_000_000_000n + BigInt(frac.padEnd(12, "0"));
          if (atomic === 0n || atomic > 18_446_744n * 1_000_000_000_000n) {
            return null;
          }

          out.amount = value;
        } else if (name === "tx_description") {
          out.description = cleanText(value, 200);
        } else if (name === "recipient_name") {
          out.recipient = cleanText(value, 100);
        } else if (name === "tx_payment_id" && value.length > 0) {
          return null;
        }
      }
    }

    return out;
  }

  // Turns pasted or selected text into a link Xrypt can open: a monero: link unchanged, a bare address as
  // monero:<address>, or a short selection holding exactly one address. Anything else returns null.
  function toPayable(text) {
    if (typeof text !== "string") {
      return null;
    }

    const t = text.trim();
    if (isMoneroUri(t)) {
      return parseUri(t) ? t : null;
    }

    if (isAddress(t)) {
      return "monero:" + t;
    }

    if (t.length > MAX_SELECTION || CONTROL.test(t.replace(/\s+/gu, " "))) {
      return null;
    }

    ADDRESS_IN_TEXT.lastIndex = 0;
    const found = t.match(ADDRESS_IN_TEXT);
    return found && found.length === 1 ? "monero:" + found[0] : null;
  }

  // Returns the page origin (scheme://host[:port]) for a web page, and "" otherwise.
  function originOf(url) {
    try {
      const u = new URL(url);
      return u.protocol === "https:" || u.protocol === "http:" ? u.origin : "";
    } catch {
      return "";
    }
  }

  function hostOf(url) {
    try {
      const u = new URL(url);
      return u.protocol === "https:" || u.protocol === "http:" ? u.hostname : "";
    } catch {
      return "";
    }
  }

  // Returns true for a plain http page on another computer, which anyone on the network path could have changed.
  // "This computer" matches what browsers and the app's IsInsecureOrigin accept: localhost, names under
  // .localhost, 127.x.x.x and [::1].
  function isInsecurePage(url) {
    try {
      const u = new URL(url);
      const host = u.hostname.toLowerCase();
      const here = host === "localhost" || host.endsWith(".localhost") || host === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host);
      return u.protocol === "http:" && !here;
    } catch {
      return false;
    }
  }

  function badReply(message) {
    return { ok: false, error: { code: "bad-reply", message } };
  }

  // Accepts a reply only when it is Xrypt's answer to this exact request in this protocol version, and passes on
  // only the checked fields that the request type answers with.
  function checkReply(reply, id, type) {
    if (!reply || typeof reply !== "object" || Array.isArray(reply) || reply.v !== PROTOCOL_VERSION || reply.id !== id || typeof reply.ok !== "boolean") {
      return badReply("Xrypt sent a reply the Browser link cannot read. Update the app and the extension.");
    }

    if (!reply.ok) {
      const e = reply.error && typeof reply.error === "object" ? reply.error : {};
      return {
        ok: false,
        error: {
          code: typeof e.code === "string" && ERROR_CODES.has(e.code) ? e.code : "failed",
          message: (typeof e.message === "string" && cleanText(e.message, 300)) || "Xrypt could not do that.",
        },
      };
    }

    if (type === "status") {
      const network = typeof reply.network === "string" && NETWORKS.has(reply.network) ? reply.network : "";
      if (!STATES.has(reply.state) || (reply.network !== undefined && !network)) {
        return badReply("Xrypt sent a status the Browser link cannot read. Update the app and the extension.");
      }

      return {
        ok: true,
        state: reply.state,
        network,
        watchOnly: reply.watchOnly === true,
        ready: reply.ready === true,
        version: typeof reply.version === "string" && /^[0-9A-Za-z.+-]{1,32}$/.test(reply.version) ? reply.version : "",
      };
    }

    if (type === "pay") {
      return RESULTS.has(reply.result) ? { ok: true, result: reply.result } : badReply("Xrypt's reply did not say where the payment went.");
    }

    if (type === "receive") {
      const prefixes = typeof reply.network === "string" ? NETWORKS.get(reply.network) : undefined;
      return isAddress(reply.address) && reply.address.length === 95 && prefixes !== undefined && prefixes.includes(reply.address[0])
        ? { ok: true, address: reply.address, network: reply.network }
        : badReply("Xrypt's reply had no valid address.");
    }

    return { ok: true };
  }

  // Translates the browser's error for an unreachable native host into words the user can act on.
  function hostError(error) {
    const text = String((error && error.message) || error || "");
    if (/not found|no such native application/i.test(text)) {
      return { code: "not-connected", message: "This browser is not connected to Xrypt yet. Connect it in Xrypt under Settings, Browser link." };
    }

    if (/forbidden|does not have permission/i.test(text)) {
      return { code: "not-allowed", message: "Xrypt does not accept this copy of the extension. Install the Browser link extension that comes with the Xrypt release." };
    }

    return { code: "host-error", message: "The connection between Xrypt and the browser failed. Try again, and reconnect the browser in Xrypt's Settings if it keeps failing." };
  }

  // Sends one request to Xrypt. The promise always resolves within the time limit, to { ok: true, ... } or
  // { ok: false, error: { code, message } }.
  async function ask(request, timeoutMs = TIMEOUTS.get(request.type) ?? DEFAULT_TIMEOUT) {
    const message = Object.assign({ v: PROTOCOL_VERSION, id: newId() }, request);
    let timer;
    try {
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("xrypt-timeout")), timeoutMs);
      });
      const reply = await Promise.race([api().runtime.sendNativeMessage(HOST, message), timeout]);
      return checkReply(reply, message.id, request.type);
    } catch (error) {
      return {
        ok: false,
        error: error && error.message === "xrypt-timeout"
          ? { code: "timeout", message: "Xrypt did not answer in time. Try again shortly." }
          : hostError(error),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  // Runs inside the page through scripting.executeScript, only when the popup opens on it, and returns the
  // monero: links and Monero addresses a person can see there. Hidden text, transparent or off-screen elements,
  // and hidden or password fields are skipped. The scan changes nothing and sends nothing.
  function scanPage() {
    const base58 = "1-9A-HJ-NP-Za-km-z";
    const inText = new RegExp(`(?<![${base58}])[45789AB][${base58}]{94}(?:[${base58}]{11})?(?![${base58}])`, "g");
    const links = [];
    const addresses = [];
    const seen = new Set();
    const onPage = (r) => r.width >= 8 && r.height >= 6 && r.right + (globalThis.scrollX || 0) > 0 && r.bottom + (globalThis.scrollY || 0) > 0;
    // Text below this opacity is unreadable, so an address faded almost to nothing counts as hidden, like zero.
    const FAINT = 0.1;
    // Returns a color's opacity, or 1 when it states none. The opacity is the part after "/" (rgb(r g b / a),
    // oklch(l c h / a), color(srgb r g b / a), lab(...), hwb(...)) or the fourth of four comma-separated parts (rgba(r, g, b, a)).
    const alphaOf = (value) => {
      if (/^\s*transparent\s*$/i.test(value)) {
        return 0;
      }

      const inside = /^\s*[a-z-]+\((.*)\)\s*$/i.exec(value);
      if (!inside) {
        return 1;
      }

      const slash = inside[1].lastIndexOf("/");
      const commas = inside[1].split(",");
      const alpha = slash >= 0 ? inside[1].slice(slash + 1) : commas.length === 4 ? commas[3] : "";
      const n = parseFloat(alpha);
      return Number.isNaN(n) ? 1 : alpha.trim().endsWith("%") ? n / 100 : n;
    };
    // Text painted in a color with almost no opacity takes up room and passes every visibility test, yet no one sees it.
    const clear = (value) => typeof value === "string" && alphaOf(value) < FAINT;
    const paintedClear = (el) => {
      if (typeof globalThis.getComputedStyle !== "function") {
        return false;
      }

      try {
        const style = globalThis.getComputedStyle(el);
        return clear(style.color) || clear(style.getPropertyValue("-webkit-text-fill-color"));
      } catch {
        return false;
      }
    };
    // Detects a clip that leaves less than a line of text: clip: rect(...) on a positioned element, or any clip-path
    // other than none or inset(0). Payment text has no reason to be clipped, and a shape can be built to leave
    // nothing in ways no measurement keeps up with (a sliver of an inset, a tiny circle, an empty path), so every
    // clip-path counts.
    const clipped = (style) => {
      const rect = /^\s*rect\(([^)]*)\)/i.exec(String(style.clip ?? ""));
      if (rect && /^(absolute|fixed)$/.test(String(style.position ?? ""))) {
        const [top, right, bottom, left] = rect[1].split(/[\s,]+/).filter((p) => p.length > 0).map(parseFloat);
        if (![top, right, bottom, left].some(Number.isNaN) && (right - left < 8 || bottom - top < 6)) {
          return true;
        }
      }

      // A reference box alone (border-box and similar) clips to the element's own box and cuts nothing.
      const shape = String(style.clipPath ?? "").toLowerCase().replace(/\b(?:border|padding|content|margin|fill|stroke|view)-box\b/g, "").trim();
      if (shape === "" || shape === "none") {
        return false;
      }

      const inset = /^inset\(([^)]*)\)$/.exec(shape);
      const sides = inset ? inset[1].split(/\s+round\s+/)[0].trim().split(/\s+/) : [];
      return !(sides.length > 0 && sides.every((side) => /^[-+]?(?:0+\.?0*|\.0+)(?:[a-z]+|%)?$/.test(side)));
    };
    // filter: opacity(...) fades an element like opacity does, and several of them multiply.
    const filterOpacity = (style) => {
      let product = 1;
      for (const m of String(style.filter ?? "").matchAll(/opacity\(\s*([0-9.]+)(%?)\s*\)/gi)) {
        const n = parseFloat(m[1]);
        product *= Number.isNaN(n) ? 1 : m[2] === "%" ? n / 100 : n;
      }
      return product;
    };
    // Detects hiding by the element or its ancestors that checkVisibility misses: opacities and opacity filters that
    // multiply to almost nothing, a clip, a box that cuts its overflow and leaves less room than a line of text (such
    // as the 1px box used for "screen readers only" text), or a fixed box placed past the right or bottom edge of
    // the window, which never scrolls into view.
    const hiddenAround = (el) => {
      if (typeof globalThis.getComputedStyle !== "function") {
        return false;
      }

      const r = el.getBoundingClientRect();
      let left = r.left ?? r.right - r.width;
      let top = r.top ?? r.bottom - r.height;
      let right = r.right;
      let bottom = r.bottom;
      let opacity = 1;
      let fixed = false;
      for (let node = el, depth = 0; node && depth < 64; node = node.parentElement, depth++) {
        let style;
        try {
          style = globalThis.getComputedStyle(node);
        } catch {
          return false;
        }

        const own = parseFloat(style.opacity);
        opacity *= (Number.isNaN(own) ? 1 : own) * filterOpacity(style);
        if (opacity < FAINT || clipped(style)) {
          return true;
        }

        fixed = fixed || String(style.position ?? "") === "fixed";

        const cutsX = /^(hidden|clip)$/.test(String(style.overflowX ?? ""));
        const cutsY = /^(hidden|clip)$/.test(String(style.overflowY ?? ""));
        if (node !== el && (cutsX || cutsY) && typeof node.getBoundingClientRect === "function") {
          const b = node.getBoundingClientRect();
          if (cutsX) {
            left = Math.max(left, b.left ?? b.right - b.width);
            right = Math.min(right, b.right);
          }

          if (cutsY) {
            top = Math.max(top, b.top ?? b.bottom - b.height);
            bottom = Math.min(bottom, b.bottom);
          }

          if (right - left < 8 || bottom - top < 6) {
            return true;
          }
        }
      }

      // When the element or an ancestor is fixed, its place in the window is final.
      const viewWidth = globalThis.innerWidth;
      const viewHeight = globalThis.innerHeight;
      if (fixed && typeof viewWidth === "number" && typeof viewHeight === "number"
          && (left >= viewWidth || top >= viewHeight || right <= 0 || bottom <= 0)) {
        return true;
      }

      return false;
    };
    const shown = (el) => {
      if (!el || typeof el.getBoundingClientRect !== "function") {
        return false;
      }

      if (typeof el.checkVisibility === "function"
          && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true, opacityProperty: true, visibilityProperty: true })) {
        return false;
      }

      return onPage(el.getBoundingClientRect()) && !paintedClear(el) && !hiddenAround(el);
    };
    const add = (address) => {
      if (!seen.has(address) && addresses.length < 10) {
        seen.add(address);
        addresses.push(address);
      }
    };

    // Links the popup would refuse are not counted, so ten broken links cannot push valid ones out. The rules match
    // parseUri, which this function cannot call from inside the page.
    const hidden = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}\u{34F}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}-\u{180F}\u{2800}\u{3164}\u{FE00}-\u{FE0F}\u{FFA0}\u{FFFC}\u{E0100}-\u{E01EF}]/u;
    const addressShape = new RegExp(`^[45789AB][${base58}]{94}(?:[${base58}]{11})?$`);
    const payable = (href) => {
      const m = /^monero:(?:\/\/)?([^?]*)(?:\?([\s\S]*))?$/i.exec(href);
      if (href.length > 4096 || hidden.test(href) || href.includes("#") || !m || !addressShape.test(m[1].trim())) {
        return false;
      }

      const named = new Set();
      for (const pair of m[2] === undefined ? [] : m[2].split("&")) {
        const eq = pair.indexOf("=");
        const name = (eq < 0 ? pair : pair.slice(0, eq)).trim().toLowerCase();
        let value = "";
        try {
          value = eq < 0 ? "" : decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, " ")).trim();
        } catch {
          return false;
        }

        if (["tx_amount", "tx_description", "recipient_name", "tx_payment_id"].includes(name)) {
          if (named.has(name)) {
            return false;
          }
          named.add(name);
        }

        if (name === "tx_amount") {
          if (!/^[0-9]{1,8}(\.[0-9]{1,12})?$/.test(value)) {
            return false;
          }

          const [whole, frac = ""] = value.split(".");
          const atomic = BigInt(whole) * 1000000000000n + BigInt(frac.padEnd(12, "0"));
          if (atomic === 0n || atomic > 18446744n * 1000000000000n) {
            return false;
          }
        } else if (name === "tx_payment_id" && value.length > 0) {
          return false;
        }
      }

      return true;
    };

    for (const a of document.querySelectorAll("a[href]")) {
      const href = (a.getAttribute("href") || "").trim();
      if (/^monero:/i.test(href) && !seen.has(href) && payable(href) && shown(a)) {
        seen.add(href);
        links.push(href);
        if (links.length >= 10) {
          break;
        }
      }
    }

    // Text is read node by node, and the text itself must take up room on the page inside a visible element.
    const walker = document.createTreeWalker(document.body || document.documentElement, 4 /* NodeFilter.SHOW_TEXT */);
    let budget = 500000;
    for (let node = walker.nextNode(); node && budget > 0 && addresses.length < 10; node = walker.nextNode()) {
      const text = node.nodeValue || "";
      if (text.length < 95) {
        continue;
      }

      budget -= text.length;
      const matches = [...text.slice(0, 20000).matchAll(inText)];
      if (matches.length === 0 || !shown(node.parentElement)) {
        continue;
      }

      const range = document.createRange();
      range.selectNodeContents(node);
      if (onPage(range.getBoundingClientRect())) {
        matches.forEach((m) => add(m[0]));
      }
    }

    for (const field of document.querySelectorAll("input, textarea")) {
      const kind = (field.getAttribute("type") || "text").toLowerCase();
      if (kind === "hidden" || kind === "password" || typeof field.value !== "string" || field.value.length > 4096 || !shown(field)) {
        continue;
      }

      for (const match of field.value.matchAll(inText)) {
        add(match[0]);
      }
    }

    // The scanned page, so the popup can confirm it matches the origin it labels the findings with.
    const page = globalThis.location && typeof globalThis.location.href === "string" ? globalThis.location.href : "";
    return { links, addresses, href: page };
  }

  const shared = { HOST, PROTOCOL_VERSION, newId, isAddress, networkOf, copyShortcut, isMoneroUri, fit, cleanText, parseUri, toPayable, originOf, hostOf, isInsecurePage, checkReply, hostError, ask, scanPage };
  root.XryptBridge = shared;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = shared;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
