// The Xrypt Browser link popup. It reads Xrypt's state, offers the payment links found on the current page
// (searched only while the popup is open), passes a pasted address or link to Xrypt's Send tab, and fetches
// a new receive address. The popup only displays; Xrypt makes every decision and nothing is stored.
"use strict";

const { ask, fit, parseUri, toPayable, originOf, hostOf, isInsecurePage, scanPage, networkOf, copyShortcut } = globalThis.XryptBridge;
const browserApi = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);

let tabUrl = "";
let state = "unknown";

// Where a payment request ended up, according to the app's answer.
const WHERE = new Map([
  ["shown", "The payment is in Xrypt's Send tab. Check it there, then confirm."],
  ["after-unlock", "The payment opens in Xrypt's Send tab after you unlock."],
  ["waiting", "The payment opens in Xrypt's Send tab once you close Settings there."],
  ["held", "Xrypt's Send form is in use. Open the request from the notice in Xrypt."],
]);

function say(text, ok = false) {
  const m = $("message");
  m.textContent = text;
  m.classList.toggle("ok", ok);
  m.hidden = !text;
}

function setStatus(text, kind, detail = "") {
  const pill = $("status");
  pill.textContent = text;
  pill.className = "pill " + kind;
  $("status-detail").textContent = detail;
  $("status-detail").hidden = !detail;
}

function shortAddress(address) {
  return address.length > 20 ? address.slice(0, 8) + "…" + address.slice(-8) : address;
}

async function refreshStatus() {
  const reply = await ask({ type: "status" });
  if (!reply.ok) {
    state = reply.error.code;
    if (reply.error.code === "not-running") {
      setStatus("Not running", "warn", "Xrypt is not open. Open it below, or pay a link to start it.");
    } else {
      setStatus("Not connected", "off", reply.error.message);
    }

    updateButtons();
    return;
  }

  // The app reports only the state and, when unlocked, whether the wallet is ready. It never sends its version,
  // network or watch-only flag, because a decoy that differed in those could be told apart by any caller.
  state = reply.state;
  if (reply.state === "unlocked" && !reply.ready) {
    state = "starting";
    setStatus("Starting…", "warn", "The wallet on screen is still starting. Payments can open now; ask for an address shortly.");
  } else if (reply.state === "unlocked") {
    setStatus("Unlocked", "ok");
  } else if (reply.state === "locked") {
    setStatus("Locked", "warn", "Payments open once Xrypt is unlocked. Unlock it to get an address.");
  } else {
    setStatus("Not set up", "warn", "Xrypt has no wallet yet. Set one up in the app first.");
  }

  updateButtons();
}

function updateButtons() {
  const reachable = ["unlocked", "starting", "locked", "not-running", "setup"].includes(state);
  $("pay-button").disabled = !reachable || state === "setup";
  $("receive-button").disabled = state !== "unlocked";
  $("show-button").disabled = !reachable;
}

// `origin` is the page a found link came from, and "" for pasted text. Pasted text came from wherever the user
// copied it, not from the open page, and the app would otherwise name that page as the source of the request.
async function pay(uri, origin = "") {
  say("");
  const payable = toPayable(uri);
  if (!payable) {
    say("This is not a Monero address or a monero: payment link.");
    return;
  }

  const reply = await ask({ type: "pay", uri: payable, origin });
  if (!reply.ok) {
    say(reply.error.message);
    return;
  }

  say(WHERE.get(reply.result) ?? WHERE.get("shown"), true);
  if (state === "not-running") {
    await refreshStatus(); // the payment started Xrypt
  }
}

async function receive() {
  say("");
  $("receive-button").disabled = true;
  try {
    const reply = await ask({ type: "receive", label: fit($("label-input").value.trim(), 40), origin: originOf(tabUrl) });
    if (!reply.ok) {
      say(reply.error.message);
      return;
    }

    $("address").textContent = reply.address;
    $("address-box").hidden = false;
    say(reply.network !== "Mainnet" ? `This ${reply.network} address cannot receive real XMR.` : "", false);
  } finally {
    $("receive-button").disabled = state !== "unlocked";
  }
}

// Copying goes through Xrypt rather than the browser clipboard. The app keeps the address out of clipboard
// history and the cloud clipboard, watches for a program that swaps it, and clears it after 30 seconds. When the
// app cannot do that (an older Xrypt, or a locked one), the address is selected for copying by hand.
async function copyAddress() {
  const text = $("address").textContent;
  if (!text) {
    return;
  }

  const reply = await ask({ type: "copy", address: text });
  if (reply.ok) {
    say("Address copied. Xrypt removes it from the clipboard after 30 seconds.", true);
    return;
  }

  const range = document.createRange();
  range.selectNodeContents($("address"));
  const selection = window.getSelection();
  selection.removeAllRanges();
  selection.addRange(range);
  say(`${reply.error.message} The address is selected. Press ${copyShortcut(globalThis.navigator)} to copy it by hand, then check what you paste.`);
}

// Marks the network of an address, read from the address itself. Stagenet and testnet addresses hold no real XMR,
// so they are flagged and a payment to one is no surprise. Xrypt does not tell the popup its wallet's network, so
// nothing is compared here; the Send tab flags a request for another network.
function networkPill(address) {
  const network = networkOf(address);
  if (!network) {
    return null;
  }

  const pill = document.createElement("span");
  pill.className = network === "Mainnet" ? "pill" : "pill warn";
  pill.textContent = network;
  if (network !== "Mainnet") {
    pill.title = `This ${network} address cannot receive real XMR.`;
  }

  return pill;
}

// Shows the address shortened to its start and end, and in full when pressed, so it can be checked before paying.
function addressToggle(address) {
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "addr";
  toggle.textContent = shortAddress(address);
  toggle.title = "Show the full address";
  toggle.setAttribute("aria-expanded", "false");
  toggle.addEventListener("click", () => {
    const open = toggle.getAttribute("aria-expanded") !== "true";
    toggle.setAttribute("aria-expanded", String(open));
    toggle.textContent = open ? address : shortAddress(address);
    toggle.title = open ? "Show less" : "Show the full address";
  });
  return toggle;
}

// Builds one found payment. What the app can vouch for (amount, address) is shown plainly, and the page's own
// words appear in quotes, isolated so they cannot reorder the text around them.
function foundItem(item, origin) {
  const li = document.createElement("li");
  const what = document.createElement("div");
  what.className = "what";

  const head = document.createElement("div");
  head.className = "head";
  const who = document.createElement("span");
  who.className = "who";
  who.textContent = item.parsed.amount ? `${item.parsed.amount} XMR` : "Monero address";
  head.append(who);
  const network = networkPill(item.parsed.address);
  if (network) {
    head.append(network);
  }

  what.append(head);

  const words = [item.parsed.recipient, item.parsed.description].filter((w) => w).join(": ");
  if (words) {
    const says = document.createElement("div");
    says.className = "says";
    const quoted = document.createElement("bdi");
    quoted.textContent = words;
    says.title = words; // the line is cut short with an ellipsis
    says.append("“", quoted, "”");
    what.append(says);
  }

  what.append(addressToggle(item.parsed.address));

  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Pay";
  button.title = "Open this payment in Xrypt";
  button.addEventListener("click", () => pay(item.uri, origin));
  li.append(what, button);
  return li;
}

// Lists the payment links and addresses on the page the popup opened on (activeTab grants this tab, only now).
async function findOnPage(tabId) {
  if (!tabId || !originOf(tabUrl)) {
    return;
  }

  let found;
  try {
    const [result] = await browserApi.scripting.executeScript({ target: { tabId }, func: scanPage });
    found = result && result.result;
  } catch {
    return; // extensions may not read this page (browser pages, the web stores)
  }

  if (!found || !Array.isArray(found.links) || !Array.isArray(found.addresses)) {
    return;
  }

  // The tab address was read before the scan. If the tab moved to another site meanwhile, the findings belong to
  // that site and not the one the popup would name, so nothing is shown; reopening the popup scans again.
  const origin = originOf(tabUrl);
  if (typeof found.href !== "string" || originOf(found.href) !== origin) {
    return;
  }

  // Each request gets one entry; the same address and amount with different words is a separate request.
  const items = [];
  const seen = new Set();
  for (const link of found.links.slice(0, 10)) {
    const parsed = typeof link === "string" ? parseUri(link) : null;
    const key = parsed && JSON.stringify([parsed.address, parsed.amount, parsed.recipient, parsed.description]);
    if (parsed && !seen.has(key)) {
      seen.add(key);
      items.push({ uri: link.trim(), parsed });
    }
  }

  for (const address of found.addresses.slice(0, 10)) {
    if (typeof address === "string" && !items.some((i) => i.parsed.address === address)) {
      const parsed = parseUri("monero:" + address);
      if (parsed) {
        items.push({ uri: "monero:" + address, parsed });
      }
    }
  }

  $("found").replaceChildren(...items.slice(0, 6).map((item) => foundItem(item, origin)));
  $("page-source").textContent = `These come from ${hostOf(tabUrl)}. Compare them with what you expect before paying.`;
  $("page-insecure").hidden = !isInsecurePage(tabUrl);
  $("on-page").hidden = items.length === 0;
}

async function start() {
  $("pay-button").addEventListener("click", () => pay($("pay-input").value, ""));
  $("receive-button").addEventListener("click", receive);
  $("copy-button").addEventListener("click", copyAddress);
  $("show-button").addEventListener("click", async () => {
    say("");
    const reply = await ask({ type: "show" });
    if (!reply.ok) {
      say(reply.error.message);
    } else {
      await refreshStatus();
    }
  });

  let tab;
  try {
    [tab] = await browserApi.tabs.query({ active: true, currentWindow: true });
  } catch {
    tab = undefined;
  }

  tabUrl = (tab && tab.url) || "";
  $("label-input").value = fit(hostOf(tabUrl), 40);
  try {
    // A problem flagged on the toolbar button (by the right-click menu) is shown here before the flag is cleared.
    const title = await browserApi.action.getTitle({});
    if (typeof title === "string" && title.startsWith("Xrypt: ")) {
      say(title.slice("Xrypt: ".length));
    }
  } catch {
    // some browsers lack this call
  }

  try {
    // Opening the popup counts as seeing a problem flagged on the toolbar button.
    await browserApi.action.setBadgeText({ text: "" });
    await browserApi.action.setTitle({ title: "Xrypt" });
  } catch {
    // some browsers lack these calls
  }

  await Promise.all([refreshStatus(), findOnPage(tab && tab.id)]);
}

start();
