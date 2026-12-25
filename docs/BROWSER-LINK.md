# Browser link

The Browser link is a small Chrome and Firefox extension that hands payment requests to Xrypt and asks it for
receive addresses. The extension holds no key, seed, password, balance or history, and it stores nothing. Xrypt on
your computer does everything that matters. The browser can only ask, and every payment is confirmed in the program.

<p align="center">
  <img src="screenshots/extension-popup-page.png" alt="The popup on a checkout page listing the payments found there" width="300" />
  <img src="screenshots/extension-popup.png" alt="The popup after paying a link and asking for a receive address" width="300" />
</p>

## What it does

- **Pay from a page.** The popup lists the `monero:` payment links and Monero addresses visible on the current page
  (searched only when the popup opens), names the site it read them on, and shows in quotes what the page wrote about
  each one. Each entry names the network its address belongs to, read from the address itself, so a stagenet or
  testnet address is marked, and pressing the address shows all of it for checking. *Pay* opens that payment in
  Xrypt's Send tab together with the page it came from. An address or link can also be pasted into the popup, or
  selected on any page and paid with right-click, *Pay with Xrypt*. Plain `http` pages are flagged, because anyone on
  the network could have changed what they show.
- **Get a receive address.** *New address* asks Xrypt for a fresh subaddress of the wallet on screen, to paste into a
  form. The first click only asks. Xrypt shows which site is asking, with *Share address*, and once that is clicked in
  the program, *New address* again (within two minutes, from the same site) gets the address. Xrypt announces its
  start and end across the top of its window, and lists it on its Receive tab labeled *Browser* (with the site, or a
  typed label, only if *Name browser addresses after the site* is turned on in Settings). The popup's *Copy* asks
  Xrypt to put the address on the clipboard, so the program keeps it out of the clipboard history and the cloud
  clipboard, watches for another program swapping it, and clears it after 30 seconds. The browser never writes the
  clipboard itself.
- **Status.** Whether Xrypt is running, locked or unlocked, and whether the wallet is ready. Never its name, balance,
  network or kind.

Nothing is ever sent from the browser. A payment request only fills Xrypt's Send form. It is reviewed there (the
confirmation says that it came from outside Xrypt, from your browser and a named site, and that Xrypt cannot confirm
who sent it), and *Send now* is pressed in the program as for any payment. If the Send form already holds a payment
you started, or one that may have gone out and needs checking, a request does not replace it. It waits across the
top of the window, and *Open it* puts it in the form. A `monero:` link handed to Xrypt by the system, which any
program can send, always waits behind *Open it*, also when the form is empty.

## Install

1. **Connect the browser in Xrypt.** In Settings, Browser link, press *Connect* next to Chrome or Firefox. This
   writes a native messaging host manifest (and on Windows a registry key under `HKEY_CURRENT_USER`) that names this
   Xrypt and the one extension allowed to use it. *Disconnect* removes it.

   Uninstalling Xrypt with the per-user setup program or `.msi` (the default) removes it too. The uninstaller runs
   `Xrypt.exe --remove-registrations`, which deletes the Chrome and Firefox keys under
   `HKEY_CURRENT_USER\Software\...\NativeMessagingHosts`, their manifests and the `monero:` link handler, but only
   where they still lead to that copy. Connect never writes keys for Edge, Brave or other Chromium browsers, so there
   is nothing of theirs to remove. An all-users install (the setup program run as administrator) cannot clean your
   profile, so disconnect in Settings before uninstalling it. Uninstalling keeps the settings, and the next Xrypt to
   start notices the removed connections and forgets them, including whether the extension was allowed.

   Until a browser is connected, Xrypt answers no browser at all (error `not-connected`). The local channel stays
   open only so that a second launch can hand over a clicked `monero:` link, and a link can only open a payment
   request or the window, never ask for the state or an address.
2. **Install the extension.** From a release, use `Xrypt-<tag>-browser-chrome.zip` or `...-browser-firefox.zip`
   (checksums in `SHA256SUMS`). From source, `node extension/build.mjs` (Node 20 or later, no dependencies) writes
   `extension/dist/chrome` and `extension/dist/firefox`.
   - **Chrome.** Unzip, open `chrome://extensions`, turn on *Developer mode*, choose *Load unpacked* and pick the
     folder. Its id must read `iaepljanlbkpnjlngdaahjpjpjdbebej`, the only Chrome extension Xrypt answers. Other
     Chromium browsers look in their own folders and registry keys, which Connect does not write.
   - **Firefox.** Add it from addons.mozilla.org:
     [Xrypt Wallet - Browser Link](https://addons.mozilla.org/firefox/addon/xrypt-wallet-browser-link/).
     Mozilla signs it and Firefox keeps it up to date. A new version reaches the listing after Mozilla reviews it,
     so the listing can trail a release for a few days. Release builds of Firefox install only extensions Mozilla
     has signed, so the release's unsigned zip loads only from `about:debugging`, *This Firefox*, *Load Temporary
     Add-on* (it stays until Firefox restarts), or in Firefox Developer Edition or Nightly. Its id is
     `bridge@xrypt.invalid`.
3. **Allow the extension once.** The first time the extension in a connected browser reaches Xrypt, the program
   comes forward with *A browser extension asks to connect*, naming the browser and the extension id, with *Allow*
   and *Deny* (Allow ignores clicks for a moment after it appears). The question is asked only while a wallet is
   open. It expires after 60 seconds and is cleared at a lock, an idle lock and a switch of wallet or profile; using
   the extension again asks again. Until it is answered, the extension gets `busy`,
   and after *Deny* it gets `not-connected`. The answer is kept in the settings and shown next to the browser in
   Settings. *Disconnect* forgets it, so connecting again asks again.
4. **Optionally, let Xrypt open `monero:` links** (Windows and Linux). In Settings, Browser link, press *Open
   them in Xrypt*. A click on a `monero:` link in any browser then starts Xrypt (or hands the link to the copy already
   running) with the payment waiting in the Send tab. This needs no extension at all.
5. **When using the zip or tar copy,** disconnect browsers and links in Settings before deleting or moving it, since
   there is no uninstaller to do it.

### Paths it writes

| System | Native messaging hosts | `monero:` links |
|---|---|---|
| Windows | `%LOCALAPPDATA%\Xrypt\browser\xrypt.bridge.chrome.json` and `.firefox.json`, named by `HKCU\Software\Google\Chrome\NativeMessagingHosts\xrypt.bridge` and `HKCU\Software\Mozilla\NativeMessagingHosts\xrypt.bridge` | `HKCU\Software\Classes\monero` |
| Linux | `~/.config/google-chrome/NativeMessagingHosts/` and `~/.mozilla/native-messaging-hosts/` (`xrypt.bridge.json`) | `~/.local/share/applications/xrypt-monero.desktop` and a line in `~/.config/mimeapps.list` |
| macOS | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` and `~/Library/Application Support/Mozilla/NativeMessagingHosts/` | None, because the release is a plain executable and not an app bundle |

## How it fits together

```mermaid
flowchart LR
    ext["<b>Extension</b><br/>popup, right-click<br/>no keys, no storage"]
    host["<b>Xrypt.exe as native host</b><br/>no window, no vault<br/>passes messages on"]
    app["<b>Xrypt</b> (running)<br/>checks every request<br/>you confirm in it"]
    ext -- "native messaging<br/>stdin and stdout" --> host
    host -- "named pipe or Unix socket<br/>same user only" --> app
```

- The browser starts Xrypt's own executable as the native messaging host only for the extension the manifest names
  (Chrome checks `allowed_origins`, Firefox `allowed_extensions`). The host checks the caller again from the command
  line the browser gave it, and refuses anything else. It also checks that a browser started it (see
  [Which browsers may start the host](#which-browsers-may-start-the-host)).
- The host carries one message at a time to the running program over a local channel that only your user account
  can open. That is a named pipe on Windows, and elsewhere a Unix socket in your private runtime folder
  (`/run/user/<uid>`) or in Xrypt's own `0700` data folder. Both ends check that the other side runs as the same user,
  and on Windows the pipe also refuses connections from the network. On Linux and macOS both ends also check the
  program at the other end: the running program serves only a caller that runs from Xrypt's own program file (the
  native host and a second launch are that file), and the host connects only to a program running from the same file
  as itself. Where the system does not let the peer's program be read (a hidden `/proc`), nothing is answered. Where the data folder's path is too long for a
  socket, the Browser link and links stay off and the program says so. The channel is never moved to the shared
  temporary folder.
- For *Pay* or *Open Xrypt* while the program is not running, the host starts it and then passes the request on.
  Status and *New address* never start it. A copy that is running but busy or still starting is waited for, never
  started a second time. When several hosts run at once (the extension starts one for each message), one of them
  starts the program and the others wait for it: the first to open `host-start.lock` in Xrypt's data folder without
  sharing holds it until it ends (the system closes it however the host ends), and a host whose start fails lets go
  at once so the next one tries. The lock belongs to the open file, not to a thread, so it cannot be left abandoned.
- The host passes on only the fields each kind of reply has (listed below), each checked, and drops anything else
  the channel brings back.
- A second launch of Xrypt (a `monero:` link that Windows or Linux hands to it) uses the same channel to pass the link
  to the copy already running.

### Which browsers may start the host

Xrypt answers the Browser link only when a browser started the native host. The extension id on the host's command
line is text any program can pass, so the host looks at its parent process before it reads a message, and ends
without answering when the parent is not a browser it knows. The extension then reports that it could not connect.

| System | Chrome extension | Firefox add-on | What is checked |
|---|---|---|---|
| Windows | `chrome.exe`, `msedge.exe`, `brave.exe` (Chrome, Edge, Brave) | `firefox.exe` | The parent's file name, past the `cmd.exe` Chrome starts a host through; a valid Authenticode signature by Google LLC, Microsoft Corporation, Brave Software, Inc. or Mozilla Corporation, matching the name; and the same file name in the file's signed version information. No revocation lookup is made and nothing is fetched. |
| Linux | `chrome`, `google-chrome`, `google-chrome-stable`, `chromium`, `chromium-browser`, `microsoft-edge`, `microsoft-edge-stable`, `msedge`, `brave`, `brave-browser` | `firefox`, `firefox-bin`, `firefox-esr`, and `xdg-desktop-portal` (the snap of Firefox starts hosts through it) | The file name of the parent's program only, exactly (case counts). |
| macOS | `Google Chrome`, `Microsoft Edge`, `Brave Browser`, `Chromium` | `firefox`, `firefox-bin` | The file name of the parent's program only, exactly (case counts). |

- An unsigned Chromium build is refused on Windows, since its `chrome.exe` carries no signature by Google. Any
  browser not in the table (Vivaldi, Opera) is refused on every system.
- **After an update (Linux).** A browser updated while it runs reads `<path> (deleted)` in `/proc/<pid>/exe`, and so
  does a running Xrypt whose program file was replaced. A deleted path never counts as a match, so the Browser link
  stays refused, but the host no longer ends without a word: it answers each message with "Xrypt or the browser was
  updated since it started. Restart it to use the Browser link." and writes that once to Xrypt's log and to the
  browser's log of the host. Restart whichever was updated (or both).
- Connect still writes only Chrome's and Firefox's registrations ([Paths it writes](#paths-it-writes)). The table says
  which parents the host accepts, not which browsers Connect sets up.
- What the check does not stop: on Linux and macOS a program running as you can name its own file `chrome` or
  `firefox`. On Windows a program running as you can start the host with a browser process named as its parent
  (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), so there the check is defence in depth, like the `settings.json` switch
  below, not a boundary against a program running as you. On every system a program running as you can start the real browser with an extension of its own that
  claims the id (Firefox lets an unpacked add-on choose its id). The *Allow* question in Xrypt is still the step a
  person answers.
- The extension did not change for this, so there is no new version of it to install.
- **For testing only:** the check is on by default, and a top-level `"BrowserParentCheck": false` in Xrypt's
  `settings.json` turns it off. A missing, unreadable or damaged file, or any other value, keeps it on. No screen and
  no request changes it; only an edit of the file does, which the end-to-end runs make because they start the host
  from a test program and not from a browser. Do not turn it off on a computer you use.

## Protocol, version 1

Each request and each reply is one JSON object. The browser frames each with its length (a 32-bit little-endian
integer, at most 64 KiB accepted), and the local channel uses one line each (at most 32 KiB for a request and
16 KiB for a reply). The host checks every field, and the program checks it again. Unknown fields are ignored. A field given twice, another version, an unknown
type or a bad value is refused.

Requests:

| `type` | Fields | Effect |
|---|---|---|
| `status` | | The program's state. |
| `show` | | The window comes forward, and the program starts if it is not running. |
| `pay` | `uri` (a `monero:` link of at most 4096 characters, with nothing hidden in it), `origin` (optional: the page as `https://host[:port]` or `http://host[:port]`, with an IPv6 host in brackets) | The link opens in the Send tab (after the next unlock if the vault is locked). The program starts if it is not running. |
| `receive` | `label` (optional, at most 40 characters), `origin` (optional) | A new subaddress of the wallet on screen, once the user has allowed it in the program. Until then the error is `busy`. |
| `copy` | `address` (a standard address or subaddress, 95 characters and nothing else) | The program puts that address on the clipboard, but only if it gave it to this browser since the unlock. Otherwise the error is `busy`. Never accepted from a link. |

Every request carries `"v": 1` and an `"id"` (1 to 64 letters, digits, `-` or `_`) that its reply repeats.

```json
{"v":1,"id":"7f3a9c21e0b44d58","type":"pay","uri":"monero:8B...?tx_amount=1.25&tx_description=Order%204471","origin":"https://shop.example"}
```

A successful reply is `{"v":1,"id":...,"ok":true,...}` with these fields:

- `status`: `"app": "Xrypt"` and `"state"` (`setup`, `locked` or `unlocked`), and when unlocked also `"ready"`.
  Nothing else, so not the version, the network or whether the wallet is watch-only. The extension still accepts
  replies that carry those fields.
- `pay`: `"result"`, one of `shown`, `after-unlock` (it waits for the unlock), `waiting` (it opens when Settings
  closes, or when you switch from a secure wallet to another) or `held` (the Send form is in use, so it waits behind
  *Open it* in the program).
- `receive`: `"address"` and `"network"`.
- `copy`: nothing more, since the address is on the clipboard.

A `monero:` link hand-off from a second launch of the program is always answered `{"ok":true}`, whatever became of
the request (locked, a payment being confirmed, a watch-only wallet). The program tells the user the rest, so a
program sending links cannot read the program's state from the reply. A browser gets the same `busy` refusal for a
payment being confirmed and for a watch-only wallet, so a browser can tell a wallet that can pay from one that
cannot, but not which of the two refusals it got. A secure wallet on screen is answered like another screen
(`waiting`).

A refusal is `{"v":1,"id":...,"ok":false,"error":{"code":...,"message":...}}` with one of these codes:

| Code | Meaning |
|---|---|
| `bad-request`, `too-large`, `unsupported-version`, `unknown-type` | The request itself was refused. An `origin` whose internationalized name mixes alphabets in one label (Latin with Cyrillic or Greek, or Cyrillic with Greek; Latin with Han, kana or Hangul is accepted), or holds hidden characters, is a `bad-request`. |
| `not-running`, `no-vault`, `locked` | The program is not running, has no vault, or is locked. |
| `not-ready` | The wallet is still starting, or the program is busy. |
| `busy` | A payment is being confirmed in the program, or another screen covers the wallet. |
| `too-many` | More than 6 payment requests, 5 new addresses, 10 *show*, 10 *copy*, 3 pairing questions or 60 *status* requests a minute from one sender (Chrome, Firefox, a link); more than 20 messages a minute through one native host, which then ends; or more than 20 requests a second to the program over all connections. |
| `failed` | The request failed. |
| `not-connected` | This browser is not connected in Xrypt's Settings. |

Messages are fixed sentences, so no error text from inside the program reaches the browser. The code `watch-only`
is never sent (a watch-only wallet gets `busy`); the extension and the native host still accept it from older
versions.

## Threat model

The browser is untrusted. It can ask but never decide, and it holds nothing worth stealing.

### What it protects against

- **Information stealers that copy browser data.** Wallet extensions that keep an encrypted vault in the browser
  profile get it stolen and cracked. This one keeps nothing: no storage permission, no `localStorage` or IndexedDB,
  no keys, no seed, no balance, no address book. A copied browser profile holds the extension's code and nothing else
  of yours.
- **Web pages.** A page cannot talk to the extension. It has no content scripts, no `externally_connectable` and no
  web-accessible resources (so a page cannot even detect it), and its pages forbid network access
  (`connect-src 'none'`). The popup reads the page only when it is opened, taking the page's text and the contents of
  its form fields, from which it keeps only `monero:` links and Monero addresses. It leaves out, as best it can, what
  a person cannot see (hidden text, text painted or faded to almost nothing, text clipped away almost entirely by a
  clip-path or a box around it, text off the page, hidden and password fields), names the site it read, and shows the
  page's own words in quotes. Text cut short by its own box, covered by another element, masked, blurred, very small
  or the color of its background is still listed.
  Nothing goes to Xrypt until Pay is pressed. Names and descriptions in the list come from the page, so check the
  address itself. A right-click payment names the frame the selection is in, not the page around it (a blob: frame by
  the site that made it). A frame inside the page with no web address of its own (srcdoc, about:blank or data:), or one that
  has not loaded a page, names no site, since another site's frame embedded in the page can write one.
- **Other extensions.** The native host answers only the Browser link's id (Chrome checks the origin, Firefox the
  add-on id, and the host checks both again), and only when a browser started it
  ([Which browsers may start the host](#which-browsers-may-start-the-host)). An unpacked extension carrying the Browser link's public key gets the same
  Chrome id, so this keeps out other installed extensions, not a copy someone loads on purpose.
- **Other people on the computer.** The local channel is limited to your user account. A server or client running as
  anyone else is refused, and on Windows so is your own account connecting from another computer.
- **Another program on the channel (Linux and macOS).** The running program serves only Xrypt's own program file, and
  the host and a second launch send only to a copy running from their own file, so a program of your account that
  connects to the socket, or removes it and listens in its place, is not answered. Two copies of Xrypt installed in
  different places do not hand links to each other. A program that injects code into a real copy as it starts
  (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`) is not stopped by this.
- **A lookalike site name.** A site with an internationalized name is shown in both forms, the ASCII one (`xn--...`)
  first and the Unicode one after it in brackets. A name that mixes alphabets in one label (Latin and Cyrillic, Latin
  and Greek, Cyrillic and Greek) is refused; Latin with Han, kana or Hangul (`e家.example`) is accepted, as the
  Unicode restriction levels (UTS #39, highly restrictive) allow. A name written
  wholly in one alphabet that looks like another (all Cyrillic letters that read as Latin) is not refused; its
  `xn--` form, shown first, is the sign to look for.
- **A compromised browser tab.** Browser content runs sandboxed. It cannot open the channel, and nothing the program
  sends back is a secret.
- **An address swapped by something else.** A payment request is only ever a proposal in the Send tab, with where it
  came from shown first on the form and on the confirmation, and with the request's own words in quotes, cleaned of
  anything that changes how text reads (line breaks, right-to-left overrides, invisible characters). A request never
  replaces a payment being confirmed, and one that would replace a filled form, or a payment that may have gone out,
  waits behind *Open it*. *Review* and *Send now* ignore clicks for a moment after a request lands or the confirmation
  appears. A new receive address is made only after *Share address* is pressed in the program. Like *Send now*, that
  button ignores clicks for a moment after it appears, because the window comes forward with it. It takes a click and
  no key presses it, and with Enhanced Security on, input from another program is dropped. The address is announced
  across the top of the program's window with its start and end, and labeled *Browser* on the Receive tab, for
  comparison with what the browser shows. The page a request came from is what the extension reports, and a program on
  your computer can claim any page.
- **Being repointed.** At every start, and when its window comes back to the front, Xrypt checks that each browser
  connection it made still leads to it, comparing the exact path it wrote and the program file there (SHA-256,
  against the program file as read first thing at start, so a file replaced at the same path later is reported too).
  If another program
  rewrote one, to stand in for Xrypt and hand the browser its own "receive" address for example, a warning across the
  top of the window names the program it now leads to. A connection that was removed is mentioned once, then
  forgotten. The same applies to `monero:` links. On Windows, a program that takes the channel's name before Xrypt
  starts is noticed and reported, but one that joins it after Xrypt has started is not.
- **Floods.** At most 6 payment requests, 5 new addresses, 10 *show*, 10 *copy*, 3 pairing questions and 60 *status*
  requests a minute are accepted from each sender (Chrome, Firefox, a link). Links, which any program can send, do
  not use up a browser's allowance. One native host answers at most 20 messages a minute, the running program
  accepts at most 20 requests a second over all connections, and only one host at a time starts the program. The
  20-a-second limit is one budget shared by browsers and `monero:` links, so a program flooding links can hold a
  browser's requests back for that second; this is accepted, since it delays and reveals nothing. A pairing question asked again while it shows changes nothing, so it neither
  raises the window nor restarts the hold on Allow, and the window comes forward at most every two seconds. An
  extension not yet allowed gets one fixed sentence whether a wallet is open or not, so its reply tells nothing about
  the program's state. A message
  over 64 KiB from the browser, a request over 16 KiB, or one over 32 KiB on the local channel, is refused.
- **Someone at the locked computer.** While Xrypt is locked, its lock screen says only that a payment request is
  waiting, not where it came from. A request waits at most 10 minutes. The pairing question is never shown on the
  lock screen: it needs an open wallet and is cleared at a lock.

### What it does not protect against

- **Malware running as you that can do what you can.** It can read and write your files, log your keystrokes, read the
  memory of your programs (unless Enhanced Security is on, see below) and rewrite any of the files and registry keys
  above. No software wallet survives that. The Browser link does not make it worse, since there is nothing in the browser
  to steal, and the integrity check catches one way of abusing the Browser link, repointing its registration. Such a program has
  other ways (answering on the channel, editing an unpacked extension), so compare addresses with the program, and keep
  real funds where malware is not.
- **A malicious update of the extension.** It still could not sign or send anything, but it could propose a payment to
  its own address or show an address that is not yours. Check what the program's confirmation says, and compare
  addresses with the program. Install the Browser link only from this repository's releases or its official store
  listing.
- **Another add-on with the same id.** The Browser link's listing on addons.mozilla.org holds its Firefox id,
  `bridge@xrypt.invalid`, and Mozilla signs no other add-on with it. A temporary add-on loaded from `about:debugging`,
  or an unsigned one in Firefox Developer Edition or Nightly, can still carry it, so install the Browser link only
  from its listing or this repository's releases. The Chrome id comes from the public key in the extension's manifest,
  whose private half is not in this repository, so no store listing can claim it. A store listing would get an id of
  its own, added to the program in a release. Anyone can still load an unpacked copy with that key and get the same
  id, which is another reason to install only from this repository.
- **Whoever sees your screen.** The popup shows the receive address it got.
- **Telling profiles apart.** Status does not say the network of the wallet on screen or whether it is watch-only. An
  address given to the browser carries its network, so a decoy on another network than the real wallet can then be
  told apart. Keep them on the same network if that matters.

## Enhanced Security

Settings, Enhanced Security (Windows, off by default) takes away common ways malware watches and drives a desktop
wallet. Screenshots and recordings show nothing where the window is, key presses and clicks that did not come from a
device are dropped (so hidden-VNC tools cannot press its buttons), other programs cannot read its window through
accessibility interfaces or open its memory (or its wallet backend's), and it refuses to start on a hidden desktop. It
does not cover the Browser link's channel. A program running as you can still put a payment in the Send form, so check
the address before pressing *Send now*. Screen readers, voice control, password-manager auto-type and remote-control
tools cannot operate Xrypt while it is on. Turning it on asks for one click, and if that click does not get through (an
unusual input device), it turns itself off again. It is kept on only once the click arrives. If it stops taking your
input later, close Xrypt and start it once with `Xrypt.exe --no-enhanced-security`. See
[SECURITY.md](../SECURITY.md#enhanced-security).

On Linux the setting protects memory only: other programs of your account cannot read that of Xrypt or its wallet
backend. The Browser link works as before, through a second Xrypt process (`Xrypt --browser-link-relay`) that you may
see in a list of processes. If it ends, Xrypt says so, and the Browser link is off until you restart Xrypt.

## Development

- `node --test extension/test/*.test.mjs` runs the extension's unit tests with Node's own runner and no dependencies.
- `node extension/build.mjs [--zip <dir> --name <prefix>]` produces both builds, and reproducible zips with `--zip`.
  The build stops if the extension ids it produces are not the ones the program allows
  (`src/Xrypt.Engine/Browser/BrowserRegistration.cs`).
- The end-to-end runs exercise the real native host. The Linux headless run and the Windows run of the published exe
  ask for status, a receive address and payments (one into an empty form, one held behind *Open it* over a form the
  user changed, one while locked), and check what happens on the program's own screens. Both write
  `"BrowserParentCheck": false` into the settings file of their own test profile, because they start the host
  themselves ([Which browsers may start the host](#which-browsers-may-start-the-host)).
