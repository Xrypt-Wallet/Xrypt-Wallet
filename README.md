<p align="center">
  <img src="docs/readme/banner.svg" width="100%" alt="Xrypt" />
</p>

# Xrypt

Xrypt is a desktop Monero (XMR) wallet for Windows, Linux and macOS, built around a vault that holds two
profiles behind two passwords. The second password, the duress password, opens a decoy profile that cannot be
told from a real one, either from the file or from inside the decoy.

The vault is sealed with AES-256-GCM under an Argon2id key. Monero key derivation, transaction signing and proofs use the official
`monero-wallet-rpc` on loopback. Xrypt also checks address checksums locally. A built-in Tor
client, installed only after its signature verifies, carries node traffic and fails closed. Clipboard and
lookalike-address checks, and the optional Enhanced Security mode on Windows and, for memory alone, Linux, make the common wallet
malware techniques harder to use.

<p align="center">
  <img src="https://img.shields.io/badge/status-beta%2C%20unaudited-red" alt="Status: beta, unaudited" />
  <img src="https://img.shields.io/badge/license-BSD%203--Clause-green" alt="License: BSD 3-Clause" />
  <img src="https://img.shields.io/badge/.NET-10.0-512BD4" alt=".NET 10" />
  <img src="https://img.shields.io/badge/Avalonia-12-8B44AC" alt="Avalonia 12" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-blue" alt="Windows, Linux, macOS" />
</p>

<p align="center">
  <img src="docs/screenshots/wallet-receive.png" width="49%" alt="The Receive tab with a QR code and the full address, reached through the built-in Tor" />
  <img src="docs/screenshots/wallet-history.png" width="49%" alt="The History tab as a ledger with the running balance" />
</p>

Xrypt is a beta, unaudited release. None of its protections replaces a strong, unique vault password, a seed kept offline,
and a computer that is free of malware. A stolen vault with a weak password can be guessed offline, and a
misconfigured setup protects less than it appears to. [SECURITY.md](SECURITY.md) describes each protection and
where it stops.

## Contents

- [How it works](#how-it-works)
- [Protection](#protection)
- [Features](#features)
- [Getting started](#getting-started)
- [Guides](#guides)
- [Screens](#screens)
- [Restore heights](#restore-heights)
- [Where data is stored](#where-data-is-stored)
- [Project layout](#project-layout)
- [Building from source](#building-from-source)
- [Troubleshooting](#troubleshooting)
- [Questions](#questions)
- [Planned work](#planned-work)
- [License and credits](#license-and-credits)

## How it works

Reimplementing Monero's cryptography is the most dangerous thing a wallet can do, so Xrypt does not do it. It
starts the official `monero-wallet-rpc` (downloaded and verified by you, or fetched and verified by the
program, see [Getting started](#getting-started)) as a child process that listens on a random loopback port
over TLS, under a certificate and credentials made for that session. It restores the wallet from its seed into a
private temporary folder and talks JSON-RPC to it. That child process syncs against a `monerod` node, your own or a public one.

```mermaid
flowchart LR
    app["<b>Xrypt</b><br/>vault, duress logic, interface"]
    rpc["<b>monero-wallet-rpc</b><br/>official Monero build:<br/>keys, signing, addresses"]
    node[("<b>monerod</b><br/>a Monero node")]
    app -- "JSON-RPC over TLS on 127.0.0.1<br/>per-session certificate and credentials" --> rpc
    rpc -- "built-in Tor<br/>or your own proxy" --> node
```

Xrypt's own code is responsible for three things: the encrypted vault format, the duress and deniability
logic, and the interface. With the built-in Tor on, the link to the node goes through a `tor` that the program
runs (Tor Project's own build, checked against its signature at install), so the node never sees your IP
address.

## Protection

### Against theft and coercion

<p align="center">
  <img src="docs/screenshots/create-vault-duress.png" width="49%" alt="Creating a vault with a duress password and a decoy wallet" />
  <img src="docs/screenshots/unlock.png" width="49%" alt="The unlock screen, the same for either password" />
</p>

| Threat | Response |
|---|---|
| A stolen computer or a copied vault | Seeds and keys are sealed with AES-256-GCM under a key derived by Argon2id (256 MiB, 4 iterations), so every password guess is slow and costly. Settings and logs hold no secret, and each wallet's working files are shredded at lock. |
| Being forced to unlock | The duress password opens a decoy profile with its own wallets and contacts, in a slot of the same size and shape as the real one, after the same unlock work. Someone holding the vault file and that password finds nothing that marks a second profile, and the log records nothing that tells the two apart. The limits, such as copies of the vault taken at different times or a decoy that was not opened since an update, are in [SECURITY.md](SECURITY.md#limits). |
| The real profile must not be found | Optional wipe-on-duress. Unlocking with the duress password, or changing it, overwrites the real profile with random data on that device and shreds the vault copies that Settings, Restore from backup kept. |
| Guessing at the lock screen | Wrong passwords slow down (Standard, Strict or Off), and an optional auto-destroy removes the vault after 5 to 100 of them. Weakening either takes 24 hours, and the lock screen never says how many tries are left. |
| A photographed or stolen seed | A new wallet can get a seed passphrase (Monero's seed offset). Its 25 words then open it only together with the passphrase, and alone they open an empty wallet. |
| A laptop left unlocked | Xrypt locks after the idle time you set and when the session locks or the computer sleeps (on by default, on Windows, Linux and macOS). Locking stops every wallet backend and zeroes the vault's key. |
| Someone at the lock screen | Settings open only after a password of the vault, and with a wallet open, choosing another monero-wallet-rpc or tor takes that wallet's password, so nobody at the keyboard can hand a seed to a program of their own. |
| A guessable password | A new or changed password, the duress password included, must be rated Fair or better by the strength meter (about 40 bits by its estimate), which discounts common words, sequences, keyboard runs and repeats. A vault made earlier keeps opening with the password it has. |

### Against malware

<p align="center">
  <img src="docs/screenshots/clipboard-swap.png" width="49%" alt="A copied address swapped by another program, caught and cleared" />
  <img src="docs/screenshots/send-lookalike.png" width="49%" alt="Send calling out an address that only looks like a contact's" />
</p>

| Threat | Response |
|---|---|
| Information stealers that copy files and browser profiles, and cloud copies | They find the vault sealed and nothing else worth taking. No seed, private key or password is written in plain text unless you save a seed backup yourself, and the Browser link holds no key, seed or balance and stores nothing. A stolen vault can only be guessed at offline, at Argon2id's cost. With a seed passphrase, even a stolen seed backup opens an empty wallet, because the file says that a passphrase is needed but does not contain it. Saving a seed backup into a folder that a cloud service syncs asks first, and an encrypted seed backup, which opens only with its passphrase, is the one to keep there. |
| Clipboard hijackers | For four seconds after an address or payment link is copied, Xrypt watches the clipboard. An address put in its place is cleared, and a warning stays until it is dismissed and says when the clearing failed. Copies stay out of the Windows clipboard history and cloud clipboard and are cleared after 30 seconds. |
| Address poisoning and lookalikes | Send and the confirmation call out an address that begins and ends with the same four characters as a contact's, one of the wallet's own, or one paid before, without being it. |
| Screen capture, Recall, screen sharing | With [Enhanced Security](#enhanced-security) on, the window is left out of screenshots, recordings, Windows Recall and screen sharing. |
| Hidden-VNC remote control | With Enhanced Security on, only input that Windows reports as coming from a device acts in Xrypt's window. Injected keys and clicks and faked window messages are dropped (Windows' own file dialogs are separate windows and take them), and Xrypt refuses to start on a hidden desktop. In every mode, no key press sends a payment, because *Send now* takes a click. |
| Programs that read the window or its memory | With Enhanced Security on, the window answers no UI Automation requests (Windows), and other programs of your account cannot open Xrypt or its monero-wallet-rpc to read their memory (Windows and Linux). |
| A fake or tampered monero-wallet-rpc or tor | *Download & install* checks the release's signature against a key pinned in the program (binaryFate's for Monero, the Tor Browser Developers' for Tor) and the download against its signed SHA-256, or installs nothing. A validly signed list older than one this computer verified before is refused as a possible replay. Before every start, an installed copy must still match the hashes recorded at install. The backend is only ever started from a full path. |
| An impostor on the wallet's port | monero-wallet-rpc listens on 127.0.0.1 only, on a random port, over TLS under a certificate made for that session, which is the only one the program accepts, and behind per-session credentials that never appear on a command line. Every call first checks that the port is still held by the process the program started, so no seed goes anywhere else. Web pages (cross-site requests, DNS rebinding) are refused. |
| A tampered browser connection | At every start an integrity check confirms that each browser connection still leads to this Xrypt, byte for byte, and warns when one does not. Payments that come from the browser are confirmed in the program, never in the browser. |

No wallet can make an infected computer safe. A program running as you can still log what you type, read the
vault file and guess at its password, or replace Xrypt's files or settings before it starts, and one running as
an administrator is not held back at all. These measures remove the easy techniques that common malware uses
to watch and drive a wallet. [SECURITY.md](SECURITY.md#enhanced-security) describes where each one stops.

### Enhanced Security

<p align="center">
  <img src="docs/screenshots/settings-enhanced-security.png" width="70%" alt="Settings with Enhanced Security" />
</p>

Settings, Enhanced Security (Windows and Linux, off by default) closes the common ways malware watches and drives a
wallet. On Linux it protects memory only. While it is on:

| Protection | Effect |
|---|---|
| Screen capture | On Windows, screenshots, recordings, Windows Recall and screen sharing show nothing where Xrypt is (`WDA_EXCLUDEFROMCAPTURE`, the protection VeraCrypt uses). |
| Input | Only key presses and clicks that Windows reports as coming from a device (keyboard, mouse, touchscreen or pen) act. Input injected with `SendInput`, and faked window messages, the way hidden-VNC malware drives a window, are dropped. |
| Accessibility | On Windows, the window answers no UI Automation or MSAA requests, so other programs can neither read its text (an address, a balance, a seed being shown) nor press its buttons that way. |
| Memory | Windows seals the vault key between uses. Linux and macOS request locked memory, but a process capture can read the key. On Linux, only root can take one of Xrypt or its monero-wallet-rpc, from the next start on. In a container of your own account (rootless podman, toolbox) that does not hold, so no wallet opens where Xrypt can tell. [SECURITY.md](SECURITY.md#enhanced-security-on-linux) names the kind it cannot tell. On Windows, Xrypt and its monero-wallet-rpc get an access list that stops other programs of your account from opening them to read or write their memory, or to start a thread in them. |
| Hidden desktops | On Windows, Xrypt refuses to start on a desktop other than the one you see, since hidden-VNC malware runs its programs on a desktop of its own. |

On Windows, a green border around the window shows that it is on. Turning it on asks for one click within 20 seconds and
turns itself off again if that click does not get through. Turning it off in Settings takes your password.
Screen readers, voice control, password-manager auto-type and remote-control tools cannot operate Xrypt while it
is on. The steps are in [the guide](#enhanced-security-1), and the limits in
[SECURITY.md](SECURITY.md#enhanced-security).

### On the network

<p align="center">
  <img src="docs/screenshots/settings-tor.png" width="49%" alt="Settings with the built-in Tor connected" />
  <img src="docs/screenshots/wallet-tor-connecting.png" width="49%" alt="A wallet waiting for Tor, with nothing sent directly" />
</p>

- **A Tor client of its own.** With *Built-in Tor* chosen, Xrypt runs Tor Project's own `tor`, installed only
  after Tor Project's signature and the download's checksum verify. Node traffic, node checks and downloads go
  through it. It is the default for a new install. On a network that blocks Tor it connects through bridges: obfs4,
  Snowflake or meek from the same signed bundle, or bridges you paste.
- **Fails closed.** While Tor connects, or if it stops, wallets wait, and nothing falls back to a direct
  connection. A badge on every wallet says how it reaches its node (TOR, PROXY, DIRECT or LOCAL NODE).
- **Separate circuits for every wallet.** Up to eight wallets open at once reach their nodes from different Tor
  exits, and a wallet opened again gets new circuits. The program's checks of each node come at varying
  intervals, so wallets opened together do not ask in step.
- **Tested byte for byte.** Integration tests keep everything that crosses a stand-in proxy while a seed is made,
  a wallet restored and synced and a payment sent, and fail if three seed words in a row, either private key or
  the wallet file's password appear in it, or if anything connects anywhere but the wallet's node. Node names are
  resolved by Tor, never on this computer.
- **Pinned node certificates.** An `https://` node is pinned to its certificate, or held to the one it showed when
  the wallet started, so that through Tor, a proxy or directly, the wallet syncs only from the node that shows it, and
  says so when it changes. The first start offers to keep that pin, and *Use without checking* skips the check for a
  node on purpose. See [Pin a node's certificate](#pin-a-nodes-certificate).
- **What Tor cannot hide.** The node still sees which blocks a wallet asks for and the transactions it sends, and
  Tor's own files show that it is used on this computer. See [SECURITY.md](SECURITY.md#network-and-tor).

## Features

| Feature | Description |
|---|---|
| Several wallets per password | Any number of wallets behind one password, switched from the top of the screen: new, restored from a seed or from keys, or watch-only (address and view key). Each runs its own backend and keeps syncing in the background. |
| Contacts, labels, notes | An address book, names for subaddresses and accounts, and a note on any transaction, all sealed in the vault with the wallets and never in wallet files, which are shredded at lock. |
| Several recipients | Up to 15 recipients in one transaction with one fee. A pasted `monero:` payment link fills the form, and Receive makes payment links and QR codes with an amount and a description. |
| Exact fee before sending | The transaction is built and signed first without being broadcast, and the confirmation shows the exact fee and total. Confirming broadcasts that same signed transaction. |
| Unambiguous amounts | Typed amounts are parsed the same way on every system (`0,25` is 0.25 XMR everywhere, never 25) and read back before anything is built. |
| Receive with a QR code | The address as a QR code (`monero:` URI) with the full address under it in a monospace face. CI decodes the rendered QR code and checks that it matches the address shown. |
| History as a ledger | Status, date, labels (who was paid, which address received), incoming and outgoing amounts with fees, and the running balance, in aligned figures. |
| Coin control | The Coins tab lists unspent coins with the label of the address each arrived at. A frozen coin is never spent (Send max included) until it is unfrozen, and the frozen list is sealed in the vault. |
| Coin choice | Tick the coins of an account a payment may use. The rest are held back for that payment, and the result is checked against the choice before review. Send max sweeps only the chosen coins. |
| Secure wallet | A separate wallet made from the seed and a passphrase typed at each open and never stored. Nothing of it is kept in the vault, and its files can optionally be kept in a folder you choose. |
| Offline signing | A watch-only wallet prepares a payment, a computer without a connection reviews and signs it, and the watch-only wallet sends it. Files carry each step. The review shows what the signing computer decoded itself. See [Sign payments offline](#sign-payments-offline). |
| Key images for watch-only wallets | A file from the full wallet shows a watch-only wallet what was spent. The import needs your own node on this computer. |
| Backup nodes | Up to four per wallet. The wallet moves to the first one that answers when its own node stops, never during a payment. |
| Pinned node certificates | The first start on an `https://` node reads its certificate, runs under it and offers to pin it; Manage pins it too, or uses the node without checking. The wallet and its checks then accept that node only with that certificate, through Tor or a proxy too, and say so when it changes. See [Pin a node's certificate](#pin-a-nodes-certificate). |
| Proofs | The transaction key of any payment sent (safe to share, since it cannot spend), a check for anyone's payment, signed messages, and reserve proofs, each made and checked in Tools. |
| Address check on import | Importing a seed shows the derived primary address for confirmation before anything is saved, which catches a wrong seed offset, a typo or the wrong network. |
| Remember sync progress | Optional. Unlocking continues where each wallet's scan stopped instead of scanning again, from an encrypted `wallets.cache` built like the vault, with one equal part per password. See [Restore heights](#restore-heights). |
| Verified backend install | Bring your own `monero-wallet-rpc`, or press Download & install, which checks getmonero.org's `hashes.txt` against binaryFate's signature (key pinned in the program) and the download against its signed SHA-256 before installing anything. |
| Tor bridges | For a network that blocks Tor: the obfs4, Snowflake and meek bridges of the Tor Expert Bundle, or bridge lines you paste (obfs4, webtunnel, meek and Snowflake, or plain bridges). The transport program `lyrebird` comes from the same signed bundle as `tor` and is checked against its recorded hash before every start. See [Route everything through Tor](#route-everything-through-tor). |
| Browser link | A Chrome and Firefox extension that pays `monero:` links and addresses from web pages and gets fresh receive addresses through the program. It holds no key, seed or balance, stores nothing, and every payment is confirmed in Xrypt. |
| Windows installers | A per-user setup program or `.msi` (no administrator rights) with a Start menu entry and an uninstaller. Neither touches the vault in `%APPDATA%`. The zip works as well. |
| Price rates | Optional, off by default. The balance in USD, CAD, EUR or GBP beside XMR, from a chosen service (CoinGecko, Coinpaprika or Kraken), asked through the Tor or SOCKS route about every 5 minutes while a wallet is open. |
| Check for updates | A button in Settings, under About, that asks GitHub once which release of this repository is the latest and says whether yours is it. Nothing checks on its own, and nothing is downloaded. The answer is not signed: a hostile network can hide a newer version or name one that does not exist, but it can install nothing. |
| Themes | Settings, Appearance offers the dark theme (the default), a light theme, a Monero theme in black and orange, Dreamland in twilight purple and blue, Regal in white and gold, Sinister in black and gold, or the system's choice of dark or light. It is the same for every password. |
| No custom Monero key derivation, signing or proofs | Monero key derivation, signing and proofs are done by the official `monero-wallet-rpc`. The program carries two pieces of cryptographic code of its own. A Keccak-256 checks address checksums and is tested against Monero's own test vectors. An Argon2id, with the BLAKE2b it needs, derives the vault key. It is adapted from the open-source library `Konscious.Security.Cryptography.Argon2` 1.3.1, which earlier versions used as it is, so that its memory can be erased, and it is tested against the published vectors, answers from the reference implementation, and that library. The vault is encrypted with .NET's `AesGcm`. |

## Getting started

Three things are needed: a release of Xrypt, the official Monero CLI tools, and a node to sync against.

### 1. Get the release

Download the latest `Xrypt-<tag>-<platform>` archive from the [releases page](https://github.com/Xrypt-Wallet/Xrypt-Wallet/releases),
check it against `SHA256SUMS` and that file's signature ([Verify a download](#verify-a-download)), and extract it.
**This repository is the only official source.** Xrypt is not
sold or distributed anywhere else, and a copy from another site, a mirror, a forum post or a search ad is not ours,
so do not use it with real funds. The program names this address in Settings, under About, so you can compare it with
where yours came from. It is one self-contained executable that needs no .NET install (Windows 10 or 11 x64, Linux x64,
macOS on Apple Silicon). On macOS the check that the wallet backend's port belongs to the program reads the system
`netstat`; it is the newest of the three platform checks and has had the least use ([SECURITY.md](SECURITY.md#limits)).

On Windows, `Xrypt-<tag>-win-x64-setup.exe` (or the `.msi`, for MSI deployments) installs for your user
without administrator rights, adds a Start menu entry and an uninstaller, and never touches the vault. Pick one of
the two and keep to it: both install to `%LOCALAPPDATA%\Programs\Xrypt` but track it separately, so uninstalling one
removes the program the other still lists. Binaries
and installers are unsigned, so Windows SmartScreen asks before the first run, and macOS refuses it: after that
first try, allow Xrypt under System Settings, Privacy & Security, with Open Anyway. The
`...-browser-chrome.zip` and `...-browser-firefox.zip` files beside them are the optional Browser link (see
[the guide](#pay-from-the-browser)).

#### Verify a download

Each signed release has, beside `SHA256SUMS`, a file `SHA256SUMS.asc`: a signature of `SHA256SUMS` made with the
Xrypt release key. The key's fingerprint:

<!-- release-key:fingerprint -->
`DAC9 500A 34EC 7965 EBB4 7103 8793 4873 8A34 0FFE`
<!-- /release-key:fingerprint -->

The same fingerprint is printed in SECURITY.md, in RELEASE.md and in the notes of every signed release, so check that
they agree. Get the public key from this repository (`release-key/xrypt-releases.asc`) and save it in the folder with
your downloads.

**Windows (Gpg4win).** Install Gpg4win from gpg4win.org, then open PowerShell in the folder with the downloads:

```powershell
gpg --import xrypt-releases.asc
gpg --fingerprint "Xrypt releases"
gpg --verify SHA256SUMS.asc SHA256SUMS
(Get-FileHash .\Xrypt-<tag>-win-x64.zip -Algorithm SHA256).Hash
```

The last line prints the SHA-256 of your file, which must equal that file's line in `SHA256SUMS` (upper or lower case
letters aside). In Kleopatra instead: import the key, then File, Decrypt/Verify, and pick `SHA256SUMS.asc`.

**Linux.**

```bash
gpg --import xrypt-releases.asc
gpg --fingerprint "Xrypt releases"
gpg --verify SHA256SUMS.asc SHA256SUMS
grep Xrypt-<tag>-linux-x64.tar.gz SHA256SUMS | sha256sum -c -
```

**macOS.** Install GnuPG (`brew install gnupg`), then:

```bash
gpg --import xrypt-releases.asc
gpg --fingerprint "Xrypt releases"
gpg --verify SHA256SUMS.asc SHA256SUMS
grep Xrypt-<tag>-osx-arm64.tar.gz SHA256SUMS | shasum -a 256 -c -
```

The check that matters: `gpg --verify` says `Good signature from "Xrypt releases"`, and its `Primary key fingerprint`
line equals the fingerprint above. GnuPG also prints "This key is not certified with a trusted signature". That is
expected: nobody has signed the release key, so the fingerprint is what vouches for it. If the signature is missing or
bad, or the hash differs, do not run the file.

### 2. Get monero-wallet-rpc

The trust model rests on that binary being genuine. There are two ways to get it.

- **Recommended: your own copy, verified by you.** Download the Monero CLI (not the GUI) from
  <https://www.getmonero.org/downloads/>, verify it (import the signing key and check the archive's hash against
  the signed `hashes.txt`, see [SETUP-MONERO-RPC.md](SETUP-MONERO-RPC.md)), extract it, and note the full path of
  `monero-wallet-rpc`, or put it on your PATH.
- **Convenient: let the program fetch it.** On first start, if no `monero-wallet-rpc` is found, the startup
  screen offers Download & install (also in Settings, Wallet backend). It downloads the official CLI for your
  system from getmonero.org, checks `hashes.txt` against binaryFate's signature (his key ships inside Xrypt,
  pinned by fingerprint) and the archive against its signed SHA-256, then installs only `monero-wallet-rpc` in
  your user profile. If any check fails, nothing is installed. What this trusts is described in
  [SECURITY.md](SECURITY.md#the-monero-wallet-rpc-installer).

<p align="center"><img src="docs/screenshots/startup-setup.png" width="60%" alt="Startup when monero-wallet-rpc is missing, offering Download &amp; install or your own copy" /></p>

### 3. First start and settings

1. Start Xrypt. The splash screen checks for the binary and a node. Without a binary it stops and offers
   Download & install or *Browse for my copy*. Without a reachable node it offers Continue anyway, which is
   expected on a fresh computer.
2. To use your own copy, open Settings (top right), Wallet backend, browse to `monero-wallet-rpc` (or leave the
   field blank if it is on your PATH, and the resolved path is shown), then Test. A typed path must be a full path.
   A bare `monero-wallet-rpc` is looked up on PATH, and relative paths are refused.
3. In Network & privacy, pick a stagenet public node from the list (or your own `monerod --stagenet`), then Test.
   Under *How Xrypt connects to the network*, choose Built-in Tor, and press Download & install in the Tor panel if nodes
   should never see your IP address (see [the guide](#route-everything-through-tor)). Then Save changes and Close.

### 4. Create a wallet on stagenet

Follow [Create the first wallet](#create-the-first-wallet). Stagenet coins have no value by design, which is what
you want while learning.

### 5. Try the full flow

Get coins from a community faucet (search for "monero stagenet faucet"), then receive, watch the payment confirm,
send some back, lock and unlock. A full walkthrough is in [STAGENET-TESTING.md](STAGENET-TESTING.md).

## Guides

### Create the first wallet

1. **Network and node.** Keep Stagenet, and enter a node or pick a preset.
2. **Recovery seed.** Keep *Create a new wallet* and click Create my seed. `monero-wallet-rpc` itself generates
   the seed. Write the 25 words down in order on paper, then either verify three of them or save a backup file
   (plain text for paper or an offline drive, or encrypted under a passphrase, see
   [Seed backups](#seed-backups)). Optionally add a seed passphrase (Monero's seed offset, typed twice). The
   words then open this wallet only together with it, so a stolen or photographed seed opens an empty wallet.
   Write the passphrase down apart from the words. It cannot be recovered, and without it the funds are gone.
3. **Vault password.** New passwords, including duress passwords, must be rated Fair or better. A
   long passphrase of unrelated words is both strong and memorable.
4. **Duress password** (optional). See [Set up the duress password](#set-up-the-duress-password).
5. **Create the vault.** Unlock, and the wallet opens while it scans in the background. A payment waits until the scan is
   done.

A freshly generated wallet scans only from the moment it was created (minus a day's safety margin). There is
nothing older to find, so its first sync is fast.

<p align="center"><img src="docs/screenshots/create-vault-seed.png" width="60%" alt="Writing down the recovery seed" /></p>

### Upgrading an existing vault

Export a seed backup of every wallet before opening a vault of 1.0.8 or earlier with 1.0.9 or later. The first
successful unlock on writable storage upgrades the file to format 2, which adds a checksum. Xrypt 1.0.8 and earlier
cannot read a format 2 file, so there is no way back to an older version except from the seeds. A vault on read-only
media does not open, because the wrong-password count cannot be written beside it. Copy it to a disk that can be written.

After every update, open the vault once with each of its passwords. An unlock brings only the part of the vault that its
password opens to the form of the new version. A decoy left in the old form can show someone who has the duress password
that another password has been used since (see [SECURITY.md](SECURITY.md#limits)). Leave this out for a duress password
that erases the real wallet: opening it erases that wallet.

The checksum tells a damaged file from a wrong password. A damaged file is reported as damaged, never counts as a
wrong password toward the slowdown or auto-destroy, and is never opened by force.
If the encrypted copy beside it is whole, enter its password and select **Restore the copy and unlock**. When the
copy could not be refreshed at the last save, recent changes are missing. If `wallets.dat` is gone and the copy is still
there, the lock screen says so and restores it in the same way. The damaged file stays beside the vault under a dated name.
Someone who finds both can see which parts of the vault changed since, so once the restored vault opens, select
**Delete kept copies** in Settings, Vault & backup. If the copy is damaged as well, close Xrypt, move
`wallets.dat` to another folder and start Xrypt again. Then restore a backup in Settings, Vault & backup, or import your
seed.

<img src="docs/screenshots/unlock-recovery.png" width="540" alt="Unlock offering to restore the encrypted copy after a checksum error" />

### Seed backups

*Save backup file* writes the 25 words as plain text, which is what a paper copy or an offline drive wants. *Save
encrypted backup* seals the same text under a passphrase typed twice (Argon2id and AES-256-GCM, the vault's own
primitives), so the file can sit in a folder that a cloud service syncs: without the passphrase it opens nothing, and
nothing can recover the passphrase. Either one counts as the backup that creating a wallet asks for.

When the folder you choose is kept in sync by OneDrive, Dropbox, iCloud Drive, Google Drive, Box, Nextcloud, ownCloud,
MEGA, Insync or an rclone mount, Xrypt asks before it writes anything: *Choose another folder*, *Save encrypted instead*
or *Save here anyway*. The check reads only the environment, the clients' own local settings files and the mount list
(no network, nothing stored), so it is a best effort: a service it does not know, or a folder it cannot see, is not
caught. To restore, Add a wallet, *From an encrypted backup*: choose the file, type its passphrase, and the words, the
network and the scan height are filled in, with the address shown before anything is saved. The file's layout is in
[PUBLIC-API.md](PUBLIC-API.md), so it can be opened without Xrypt.

<p align="center">
  <img src="docs/screenshots/backup-synced-folder.png" width="49%" alt="Saving a seed backup into a folder OneDrive syncs asks first" />
  <img src="docs/screenshots/backup-encrypted.png" width="49%" alt="An encrypted seed backup, sealed under a passphrase typed twice" />
</p>

### Import an existing wallet

1. Under Recovery seed, choose *Use a seed I already have* and paste the 25 words.
2. **Seed offset passphrase.** Leave it blank unless the wallet was created elsewhere with one. It is case- and
   space-sensitive, it is a separate secret that the 25 words cannot recover, and a wrong or missing offset
   silently opens a different, empty wallet.
3. **Scan from.** Choose *Full history* (the default and the safest), a specific block height (the wallet's
   creation height if known; `3,150,000` and `3.150.000` both work), or *Now* (only for a brand-new seed with no
   history).
4. Set the passwords and Create the vault.
5. **Is this the right wallet?** Xrypt opens the seed once and shows the address it derives. Compare it with the wallet
   you meant to import, and go back to fix it if it does not match. Nothing is saved until you confirm.

### Set up the duress password

The duress password opens a second, fully working profile that looks the same in the program. Under coercion,
type the duress password instead of the real one.

1. On the create screen, switch on Duress password.
2. Choose a duress password that differs from the main one and looks like a real password, and type it twice.
3. Give the decoy a seed: Make a decoy (a fresh one) or Use a decoy seed I have (one you control with a plausible
   small balance; an imported decoy always scans its full history).
4. Save the decoy's backup too, and consider keeping a little XMR on it, since an empty decoy is less convincing.
5. **Erase the real wallet from this computer when the duress password is used.** Read this twice before ticking it. Any use of the
   duress password (unlocking, or changing its password) overwrites the real wallet's slot with random data,
   permanently, on that device, and destroys the vault copies kept by Settings, Restore from backup. Enable it only if the real
   seed (and its passphrase, if it has one) is backed up elsewhere, and never use the duress password yourself.

The vault always holds two slots of equal size. Without a duress password the second slot is random filler,
which cannot be told from an encrypted profile. The decrypted contents of both slots have the same fields, with no
real or decoy marker, label or password list anywhere. Each password's profile has its own wallets and contacts,
so the decoy can hold several wallets too, and nothing in it mentions the other profile. Every action in the
program behaves the same for both. What an examiner can still learn is set out in [SECURITY.md](SECURITY.md#limits).

### Receive and send

A `monero:` link opened from outside the program (a click in any application) fills nothing in Send until **Open it** is clicked.

For a 106-character integrated address, check the payment ID with the recipient or ask for a subaddress.
To proceed with the integrated address, select **Use integrated address** on the review screen before **Send now**.

<img src="docs/screenshots/send-integrated.png" width="540" alt="Payment review asking for confirmation of an integrated address" />

**Receive.** The Receive tab shows an address as text and as a QR code. Copy address puts it on the clipboard,
which clears after 30 seconds. New subaddress (with an optional label, such as "Alice") gives a fresh, unlinkable
address for the same wallet, and a new one per payer is good practice. The Addresses list shows them all with their
labels, marks the ones that have been paid (*used*), and shows the QR code of any of them. To request a payment,
type an amount and what it is for, and the QR code and Copy payment link then carry a standard `monero:` link that
wallets fill in for the payer. Subaddresses handed out are remembered in the vault, so after a lock the next one is
new.

<p align="center"><img src="docs/screenshots/wallet-receive-addresses.png" width="60%" alt="Labeled subaddresses, with the used ones marked" /></p>

**Send.**

1. Paste the destination address (or a `monero:` payment link, which fills in the amount and shows what it is for),
   or pick someone from Contacts, and type the amount. The line under the amount shows exactly how it was read
   (for example `= 0.25 XMR`). Add a recipient pays several people in one transaction (up to 15, one fee).
   Pick a priority and click Review & send.
2. The transaction is built and signed but not broadcast. The confirmation shows every recipient (by contact name
   where there is one), the amount, the exact network fee and the total, all fixed in the signed transaction.
3. Send now broadcasts exactly that transaction. Cancel discards it, and nothing reached the network.
4. After a send, the payment proof panel shows the transaction id and key, and a new recipient can be saved as a
   contact in one click.

Send max sweeps the whole spendable balance, from every subaddress of the account, through the same review and
confirmation.

If a broadcast fails or is interrupted, the message includes the transaction id and asks you to check History
before trying again, since retrying a transaction that actually went through would pay twice.

After an unlock a payment waits until the wallet has finished its scan, because until then the balance still counts
coins that later blocks spent. The message says how far the scan is.

<p align="center">
  <img src="docs/screenshots/wallet-send-multi.png" width="49%" alt="Send with a pasted payment link and a second recipient from Contacts" />
  <img src="docs/screenshots/wallet-send-confirm-multi.png" width="49%" alt="The confirmation of a two-recipient send with the exact fee" />
</p>

### Prove a payment, sign a message, prove a balance

To prove a payment, share the transaction id and the transaction key. Both are shown after every send. For an
older payment, open it in History and choose *Prove this payment*, or use *Fetch the key from this wallet* in Tools.
The vault keeps the key of each payment sent, so this works after a lock too (a wallet keeps its last 300
payments). The transaction key proves that one payment and cannot spend anything. Never share the seed or the spend
key. To check someone else's payment, enter their transaction id, transaction key and the address that was paid,
and the wallet reports how much that address received and how many confirmations it has. It reads as confirmed
only from 10 confirmations; a payment still in the mempool can be dropped and is reported as not confirmed yet.

Tools also offers the following.

- Sign a message with the main address (which proves control of it and moves nothing), and check someone else's
  signed message.
- Prove a balance with a reserve proof (at least an amount, or everything in the account except frozen coins), and
  check someone else's. Whoever checks it learns the total proven, the transactions that paid those coins and
  their key images.
- Check spent outputs again, if a misbehaving node left the balance wrong.

<p align="center"><img src="docs/screenshots/wallet-tools.png" width="60%" alt="Tools for proving and checking payments and signing messages" /></p>

### Add, switch and manage wallets

<p align="center">
  <img src="docs/screenshots/add-wallet.png" width="49%" alt="Adding a wallet: new, from a seed, from keys, or watch-only" />
  <img src="docs/screenshots/wallet-manage.png" width="49%" alt="Managing a wallet: name, node, accounts, backup, removal" />
</p>

- **Add.** The **+** next to the wallet's name adds a new wallet (seed generated by `monero-wallet-rpc`, written
  down and checked like the first one), restores one from a seed, restores one from keys (address and private view
  and spend keys), or adds a watch-only wallet (address and private view key). A watch-only wallet sees incoming
  payments, cannot spend, and cannot see what was spent, so its balance reads as *received* (key images from the full
  wallet show it, see [Sign payments offline](#sign-payments-offline)). Before an import is
  saved, `monero-wallet-rpc` opens it (refusing keys that do not belong to the address) and you confirm the address
  it opens.
- **Switch.** Pick a wallet from the list under its name. Each wallet opened keeps running, and syncing once a
  minute, until the lock, so switching back is instant. The vault reopens on the wallet used last. Lock locks them
  all.
- **Manage.** Rename the wallet, change its node (typed, or picked from the public nodes of the wallet's network;
  applies at once with no rescan; when the old node does not answer, the wallet restarts for it, and scans again only if
  its first scan was not done) and pin the certificate of an `https://` node, create and name accounts (separate balances inside one wallet, picked next to the
  balance), show its seed and keys or its wallet info (address, public and private keys, kind, network, restore
  height; both after your password), or remove it from the vault (with your password and its name). The last wallet
  cannot be removed. A removed wallet's money stays on the blockchain, reachable only with its seed (and the seed
  passphrase, if it has one) or, for a wallet added from its keys, with its address and keys. Manage says which.

### How the node connection is protected

The public nodes in the pickers are listed by how they are authenticated: `.onion` nodes first (Tor carries them, and the
address proves which node answers; offered while the route is Tor or a proxy), then `https://` nodes, then, under *Plain
http (not authenticated)*, the `http://` ones. A Tor exit relay or your network can read and change what a plain `http://`
node sends, so choosing or typing one shows a closable note saying so. The header shows the route, connection type and network.
Select the connection type for details or open **Manage → Name & node**. The same label appears beside the node field.
For HTTPS, the label distinguishes a pinned certificate from one trusted for this session only or left unchecked.

The header shows maturing and frozen amounts when applicable. In windows under 680 px high these share a line with the
balance. **Coins** shows the spendable amount for the selected account.

A new mainnet wallet is offered the Cake Wallet `.onion` node on the built-in
Tor and its `https://` node otherwise. A wallet added beside a mainnet wallet starts on that wallet's node instead,
and a default node set in Settings is kept.

<p align="center">
  <img src="docs/screenshots/wallet-node-pill.png" width="49%" alt="Connection details for an HTTP node" />
  <img src="docs/screenshots/wallet-manage-plain-http.png" width="49%" alt="Manage showing the HTTP warning" />
</p>

### Pin a node's certificate

The traffic to an `https://` node is encrypted, but only a certificate check proves who answers. The first time a
wallet starts on an `https://` node it has no pin for, Xrypt reads the certificate the node shows and runs the wallet
under that certificate alone for the session. A notice on the wallet shows its fingerprint: compare it with the one the
node's operator gives, then press *Pin this certificate* to keep it for every session, or *Use without checking* to use
the node without checking its certificate from its next start (still encrypted, but someone who can intercept the
connection can pose as the node; Manage and the backup list then say *Not checked*). Closing the notice decides nothing,
and it comes back at the next start. Someone who already poses as the node at that first start shows their own
certificate, which is why the comparison matters. If the certificate cannot be read, because the node is down for
example, the wallet does not start: press Retry once the node is back, or pick another node. A node on this computer is
not read first; it is not checked unless you pin it.

You can also pin a node in Manage, Name & node: put the node in the field (typed, or the wallet's own), press *Check
certificate*, compare the fingerprint, and press *Pin this certificate*. A fingerprint pasted into the field above the
button is compared first, and a different one is refused. The pin is sealed with the wallet in the vault, goes with the
node into the backup list (marked *Pinned*), and holds through Tor or a proxy too. *Switch to this node* and *Add to
backups* wait until an `https://` node on another computer is pinned or chosen to be used without checking: the first
press reads its certificate. A node you only typed in the field keeps that choice once you press either button. Pinning
another certificate than the one the wallet runs under, or removing a pin, restarts its backend, without a rescan unless
its node is silent and its first scan was not done, and *Remove the pin* has the next start read the node again. `.onion` and `.i2p` nodes are authenticated by Tor and I2P and
are not offered a pin. An `.onion` node needs Tor or a SOCKS proxy of your own, and an `.i2p` node such a proxy; on any other
route Xrypt does not contact them.

A node operator reads the fingerprint with OpenSSL:

- monerod's own certificate, which `monerod --rpc-ssl enabled` writes as `rpc_ssl.crt` into its data folder and
  keeps across restarts: `openssl x509 -in rpc_ssl.crt -noout -fingerprint -sha256`
- the certificate a reverse proxy serves, read from any computer:
  `openssl s_client -connect node.example.org:18089 < /dev/null 2> /dev/null | openssl x509 -noout -fingerprint -sha256`

A certificate from a public authority (Let's Encrypt and the like) is replaced at every renewal, about every 60 to
90 days, and each one shows as a changed certificate. Nothing then syncs from the node, the sync line says *The
certificate of this node changed*, and after about a minute the wallet moves to its first backup that answers. Manage
offers *Trust the new certificate* or *Remove the pin* (*Use without checking* for a node held to the certificate it
showed at the start); nothing is pinned again by itself. A pin proves who the node is, not that it is honest
([SECURITY.md](SECURITY.md#encryption-to-the-node)).

### Contacts, history and notes

<p align="center">
  <img src="docs/screenshots/wallet-contacts.png" width="49%" alt="Contacts" />
  <img src="docs/screenshots/wallet-history-details.png" width="49%" alt="A transaction's details and note in History" />
</p>

- **Contacts.** Save the addresses you pay. Send shows who is being paid, History shows who was paid, and *Pay*
  fills the send form. Contacts belong to the password's profile, and every wallet in it shares them.
- **History.** One line per transaction (status, date, labels, incoming, outgoing and the account's running
  balance). Filter by received, sent or pending, search labels, notes, transaction ids and amounts, and click a
  transaction for its details: confirmations, which of your addresses received it, where it went, the fee, and a
  private note sealed in the vault. Export CSV asks which rows (the whole account, or what the filter shows) and which
  columns to write, and leaves the notes out unless you choose them.

### Change a password

Settings, Vault password. With a wallet open, it changes the password of the profile that is open, only that one,
whichever it is. From the unlock screen, it changes whichever profile the current password opens. The seeds do not
change. It works the same way for the main and the duress password, since a different rule for each would reveal
which is which. A new password that would also open the other profile is refused.

From the unlock screen, Settings open only after a password of the vault (either one, in the same way, and the check
writes nothing). Settings choose the program a seed is handed to, so with a wallet open, choosing another
monero-wallet-rpc or tor also asks for that wallet's password.

<p align="center">
  <img src="docs/screenshots/settings-locked.png" width="49%" alt="Settings locked behind a password of the vault" />
  <img src="docs/screenshots/settings-program-password.png" width="49%" alt="Choosing another monero-wallet-rpc asks for the open wallet's password" />
</p>

### Wrong passwords and auto-destroy

Settings, Security, Wrong passwords. Standard (the default) allows 3 free tries and then waits longer after each
wrong password. Strict allows 2 and waits longer still. Off never waits. A correct password does not clear the
count, and one wrong password is forgotten every 10 minutes. Auto-destroy (off by default) destroys the vault and
every copy the program keeps after 5 to 100 wrong passwords, silently. The only way back is then the seed (and
passphrase) or the keys of each wallet, or an exported backup.
Turning either setting down takes effect after 24 hours and can be canceled in that time. The details and limits
are in [SECURITY.md](SECURITY.md#wrong-passwords-and-auto-destroy).

### Route everything through Tor

1. Settings, Network & privacy, *How Xrypt connects to the network*: choose Built-in Tor.
2. Press Download & install in the Tor panel. Xrypt asks torproject.org for the current release, checks Tor Project's signature on
   its checksum list against the Tor Browser Developers key built into the program, checks the download against the
   signed checksum, and installs only `tor` (with its GeoIP files, and its libraries where it needs them) in your
   user profile. If any check fails, nothing is installed. To use a tor you already have, put its path in the box
   instead and press Test.
3. Save changes. Tor starts (the status line shows its progress) and from then on starts with the program. Wallets
   opened from now on reach their node through it, and the badge next to the wallet's name says TOR.

While Tor is chosen, nothing goes out directly. If Tor is still connecting, or stopped, a wallet waits ("Tor
is connecting", badge TOR · RECONNECTING) rather than connect without it. A node on this computer is the exception (badge
LOCAL NODE), because Tor cannot reach it and its traffic never leaves the computer. A wallet already open keeps its
route until it is opened again.

If a firewall or security product blocks `tor`, Settings says so within seconds and names the file to allow. To use
your own Tor (Tor Browser listens on `127.0.0.1:9150`), choose A SOCKS proxy of my own instead. What Tor does and does
not hide is in [SECURITY.md](SECURITY.md#network-and-tor).

A network that blocks Tor needs bridges. In the Tor panel, under BRIDGES, pick a type and press *Use these bridges*:
the choice is saved at once and Tor restarts through it. *Save changes* takes a choice left in the panel along, before Tor
starts. The first-run setup card shows the same panel until Tor is connected: press the button before *Download & install*
finishes, and Tor connects through the bridges from its first start. (A tor that is already on `PATH` starts with the
program on a first run, before you can choose; see [SECURITY.md](SECURITY.md#built-in-tor).)

- *obfs4*, *Snowflake* and *meek (built in)* use the bridges Tor Project ships in the Tor Expert Bundle, read from the
  installed copy at every start, so they follow Tor Project's list when Tor is installed again. They are public, and
  some networks block them.
- *Bridges I paste* takes up to 10 lines as Tor Project's bridge page or its email gives them: obfs4, webtunnel, meek
  and Snowflake bridges, or plain bridges (an address and port). A line that does not read as a bridge is named by its
  number and nothing is saved. The lines are kept in `settings.json` as written.
- The transport program, `lyrebird`, and the list of built-in bridges come from the same signed bundle as `tor`.
  Download & install puts them in a `pluggable_transports` folder beside `tor` and records their hashes, and every
  start checks them again. A Tor installed by an earlier version has no transports until Download & install is pressed
  again.
- A tor of your own (a path in the box, or one on `PATH`) can use plain bridges only. Bridges with a transport need
  the Tor that Xrypt installs.
- Through bridges Tor gets 5 minutes to connect instead of 3. If it does not connect, it stops and says why, and it
  never connects without the bridges you chose.

Bridges do not help the Tor download itself: Download & install still has to reach torproject.org, directly or through
your own SOCKS proxy, or you install tor by hand.

<p align="center"><img src="docs/screenshots/settings-tor-bridges.png" width="60%" alt="Settings with Tor connected through the built-in obfs4 bridges" /></p>

The optional price rates (Settings, Network & privacy, off by default) take the same route, and with the Direct
route nothing is asked. *Check for updates* (Settings, under About) asks GitHub only when pressed: over Tor or the
proxy, or directly when you chose Direct.

<p align="center"><img src="docs/screenshots/settings-tor-connecting.png" width="60%" alt="Settings with the built-in Tor connecting" /></p>

### Freeze coins

Every payment received is its own coin. The Coins tab lists the account's unspent coins with the amount, the
address each arrived at (by its label, a reminder of who knows about that coin), its confirmations, and whether it
is still maturing.

- Freeze a coin and the wallet leaves it out of every transaction, Send max included, until it is unfrozen. The
  balance card shows how much is frozen, and the send confirmation mentions frozen coins it left out.
- Even with ring signatures this matters, because a transaction that spends several of your coins together tells
  its recipient that they belong to one person. Freezing a coin from an exchange, or from work you keep separate,
  keeps it out of everyday payments.
- A frozen coin stays frozen. The list is sealed in the vault (the wallet file is shredded at lock) and applied
  again as soon as the wallet finds those coins after an unlock, and again right before every send.
- A watch-only wallet lists its coins but cannot freeze them, because that takes the spend key.

<p align="center"><img src="docs/screenshots/wallet-coins.png" width="60%" alt="The Coins tab with one coin frozen" /></p>

### Sign payments offline

Keep the spend key on a computer that never connects, and a watch-only copy of the same wallet on the one you use
every day. Files carry the payment between them, on a USB stick for example. Use the same version of Xrypt on both.

**Set up**

1. On the offline computer, choose *No connection* in Settings, Network & privacy, and save. Copy `monero-wallet-rpc` to
   it by hand and choose it in Settings, Backend. Create or restore the wallet there. *No connection* stops
   Xrypt only, so unplug the computer or turn its network off as well. Xrypt 1.0.9 and earlier do not know this
   choice and would connect.
2. On the online computer, add the same wallet as watch-only with its address and private view key. Set *Scan from* to a
   block before the first payment to this wallet. A wallet created without a connection does not know the current height.

<p align="center">
  <img src="docs/screenshots/settings-no-connection.png" width="49%" alt="Settings with No connection chosen on the offline computer" />
  <img src="docs/screenshots/offline-watch.png" width="49%" alt="Offline signing in a watch-only wallet: pay, export outputs, import key images" />
</p>

**Key images** show the watch-only wallet which coins are spent. It needs them before it can prepare a payment, and again
for coins that arrive later.

1. Online: Tools, Offline signing, *Export outputs*.
2. Offline: *Import outputs* with that file, then type your password and press *Export key images*.
3. Online: *Import key images*. This runs only with `monerod` on the same computer, run by your own account, because the
   node is sent every key image. They last until the lock. *Remember sync progress* keeps them with the wallet's files.

**Pay**

1. Online: type the address and amount under Tools, Offline signing, press *Prepare payment*, and save the file. Nothing
   is sent.
2. Offline: *Open payment*. The review shows every recipient, the fee and the change as this computer decoded them.
   Compare each address with the one the recipient gave you, not with the other computer. Type your password and press
   *Sign*, then save the signed file.
3. Online: *Open signed payment*, check it, and press *Send now*.

<p align="center">
  <img src="docs/screenshots/offline-sign.png" width="49%" alt="Offline signing on the computer without a connection: open a payment, export key images" />
  <img src="docs/screenshots/offline-review-sign.png" width="49%" alt="The review before signing: recipient, fee and change read from the payment itself" />
</p>

If the answer of the node is lost, the wallet marks the payment as one to check. Look for it in History. You can open the
same signed file and send it again without paying twice, because it spends the same coins. A payment prepared and signed a
second time is a different one, and both can be paid.

A file holds one payment to one recipient. Send max, several recipients and chosen coins are not available for offline
signing. What the files reveal, and what a hostile online computer can do, is in
[SECURITY.md](SECURITY.md#offline-signing).

### Keyboard shortcuts

| Keys (Cmd on macOS) | Action |
|---|---|
| Ctrl+1 to Ctrl+6 | Receive, Send, History, Contacts, Tools, Coins (Ctrl+2 opens the Send tab and sends nothing) |
| Ctrl+R | Refresh now |
| Ctrl+L | Lock the vault (every wallet) |
| Ctrl+H | Show or hide amounts |

They work wherever the focus is, a text box included: Ctrl+L on every screen while the vault is open (Settings, Add wallet
and an open sheet too), the others on the wallet screen. No key sends a payment. *Send now* on the confirmation takes
a click (mouse, touchpad, touchscreen or pen) and never takes the keyboard focus. The window reopens at the size it
was left at, and while a wallet catches up, the sync line estimates the time left.

### Pay from the browser

1. In Xrypt, open Settings, Browser link, and press Connect next to Chrome or Firefox.
2. Install the extension. In Firefox, add it from addons.mozilla.org:
   [Xrypt Wallet - Browser Link](https://addons.mozilla.org/firefox/addon/xrypt-wallet-browser-link/).
   In Chrome, unzip the release's `...-browser-chrome.zip`, open `chrome://extensions`, turn on Developer mode and
   choose Load unpacked. Every step and the reasons behind it are in [docs/BROWSER-LINK.md](docs/BROWSER-LINK.md).
3. On a checkout page, click the Xrypt button. It shows whether the program is unlocked and lists the `monero:`
   links and addresses visible on the page, with the site's name and the page's own words in quotes. Pay opens one
   in Xrypt's Send tab and says where it came from. Check the address against the page and confirm in the program.
   You can also select an address, right-click, and choose Pay with Xrypt. If the Send form already holds a payment
   you started, the request waits at the top of the window until you click Open it.

   <p align="center"><img src="docs/screenshots/extension-popup-page.png" alt="The popup on a checkout page listing the payments found there" width="280" /></p>

4. New address asks for a fresh subaddress of the wallet on screen, to paste into a form. The first press only
   asks. Xrypt comes forward, shows which site wants an address, and offers Share address. Press that, then New
   address again in the browser within two minutes. The address is labeled *Browser* (with the site only if *Name
   browser addresses after the site* is on in Settings), and the program shows the start and end of the same address
   across the top of its window.

   <p align="center"><img src="docs/screenshots/wallet-receive-ask.png" alt="Xrypt asking whether to give the browser a receive address, naming the site" width="60%" /></p>

5. Optionally, Open them in Xrypt next to *monero: links* makes any browser hand those links to Xrypt (Windows, Linux),
   with or without the extension.

The first time the extension reaches Xrypt, the program asks whether to allow it. That question needs an open
wallet, expires after 60 seconds and goes away at a lock or a switch of wallet. Xrypt answers the Browser link only
when a browser started the native host
([docs/BROWSER-LINK.md](docs/BROWSER-LINK.md#which-browsers-may-start-the-host)).

A request that arrives while the vault is locked waits for the unlock, and the lock screen says only that one is
waiting. The browser never gets a key, a seed, a balance or a wallet's name. When using the zip or tar copy,
disconnect browsers and links in Settings before deleting or moving it.

### Enhanced Security

Settings, Enhanced Security (Windows, off by default), then Save changes, then Leave it on in the bar that appears.
While it is on, screenshots, recordings, Recall and screen sharing show nothing where Xrypt is, only your own
keyboard, mouse, touchscreen or pen can press its keys and buttons, other programs cannot read its window through
accessibility interfaces or open its memory (or its wallet backend's), and it refuses to start on a hidden desktop.
A green border around the window shows that it is on. Screen readers, voice control, password-manager auto-type
and remote-control tools cannot operate it then. If the click does not get through within 20 seconds, it turns
itself off again, and it is saved as on only once Leave it on is clicked. Turning it off in Settings takes your
password (with a wallet open, that wallet's). To turn it off without a working keyboard or mouse, close Xrypt and
start it with `--no-enhanced-security`. Restart Xrypt after turning it on, so its menus and lists are covered too.
What it can and cannot do is in [SECURITY.md](SECURITY.md#enhanced-security).

On Linux the setting protects memory only: from the next start, other programs of your account cannot read the
memory of Xrypt or its wallet backend. It does not cover the screen or the keyboard, and Xrypt then shows its own
window for choosing files instead of the desktop's. Where Xrypt can tell that it does not keep those programs out, as in most
containers of your own account, no wallet opens until you turn the setting off or start Xrypt outside of it. For a fraction of a
second at each start they can still get in through the diagnostics port of .NET, and `DOTNET_EnableDiagnostics=0` in the
environment of your account closes that
([SECURITY.md](SECURITY.md#enhanced-security-on-linux)).

## Screens

Every screen below is rendered from the program's real views by `tools/ScreenChecks` (headless, with demo data on
stagenet), and the same run fails on any binding error.

| | |
|:---:|:---:|
| <img src="docs/screenshots/startup.png" alt="Startup checks" /><br/>Startup checks for monero-wallet-rpc and a node. | <img src="docs/screenshots/startup-installing.png" alt="Installing monero-wallet-rpc" /><br/>Download & install of monero-wallet-rpc, verified against binaryFate's key. |
| <img src="docs/screenshots/startup-first-run.png" alt="First run" /><br/>First run: Built-in Tor, or Direct. | <img src="docs/screenshots/create-vault.png" alt="Creating a vault" /><br/>Network, node, seed and passwords on one screen. |
| <img src="docs/screenshots/create-vault-seed.png" alt="Writing down the seed" /><br/>The seed, generated by monero-wallet-rpc itself. | <img src="docs/screenshots/create-vault-duress.png" alt="The duress password" /><br/>A duress password and its decoy. |
| <img src="docs/screenshots/unlock.png" alt="Unlock" /><br/>Unlock: either password, the same screen and timing. | <img src="docs/screenshots/unlock-payment-waiting.png" alt="A request waiting for the unlock" /><br/>A browser request waiting for the unlock. |
| <img src="docs/screenshots/wallet-receive.png" alt="Receive" /><br/>Receive with the QR code and the connection route. | <img src="docs/screenshots/wallet-receive-request.png" alt="Payment request" /><br/>A payment request with amount and description. |
| <img src="docs/screenshots/wallet-receive-addresses.png" alt="Subaddresses" /><br/>Labeled subaddresses, with the used ones marked. | <img src="docs/screenshots/wallet-send.png" alt="Send" /><br/>Send, with the amount read back as understood. |
| <img src="docs/screenshots/wallet-send-confirm.png" alt="Confirm a send" /><br/>The confirmation with the exact fee. | <img src="docs/screenshots/wallet-send-multi.png" alt="Send to two recipients" /><br/>Several recipients in one transaction. |
| <img src="docs/screenshots/wallet-send-confirm-multi.png" alt="Confirm a two-recipient send" /><br/>Each recipient by name, one fee. | <img src="docs/screenshots/wallet-sent.png" alt="Sent" /><br/>Sent, with the payment proof ready to share. |
| <img src="docs/screenshots/wallet-send-choose-coins.png" alt="Choosing coins" /><br/>Choosing the coins a payment may spend. | <img src="docs/screenshots/wallet-coins.png" alt="Coins" /><br/>Coins, with one frozen. |
| <img src="docs/screenshots/wallet-history.png" alt="History" /><br/>History as a ledger with the running balance. | <img src="docs/screenshots/wallet-history-details.png" alt="Transaction details" /><br/>A transaction's details and private note. |
| <img src="docs/screenshots/send-lookalike.png" alt="A lookalike address" /><br/>A lookalike of a contact's address, called out. | <img src="docs/screenshots/clipboard-swap.png" alt="A swapped clipboard address" /><br/>A copied address that another program replaced, cleared. |
| <img src="docs/screenshots/wallet-contacts.png" alt="Contacts" /><br/>Contacts, shared by the wallets of a password. | <img src="docs/screenshots/wallet-tools.png" alt="Tools" /><br/>Payment proofs and signed messages. |
| <img src="docs/screenshots/wallet-tools-proofs.png" alt="A payment proof that was checked" /><br/>A payment proof, checked with its transaction key. | <img src="docs/screenshots/wallet-accounts.png" alt="Accounts" /><br/>Accounts, separate balances in one wallet. |
| <img src="docs/screenshots/add-wallet.png" alt="Add a wallet" /><br/>New, from a seed, from keys, or watch-only. | <img src="docs/screenshots/wallet-watch-only.png" alt="Watch-only" /><br/>A watch-only wallet, which cannot spend. |
| <img src="docs/screenshots/wallet-manage.png" alt="Manage" /><br/>Manage: name, node, accounts, backup, removal. | <img src="docs/screenshots/wallet-manage-info.png" alt="Wallet info" /><br/>Wallet info after the password. |
| <img src="docs/screenshots/wallet-manage-node-picker.png" alt="Node picker" /><br/>Public nodes of the wallet's own network. | <img src="docs/screenshots/wallet-manage-nodes.png" alt="Backup nodes" /><br/>Up to four backup nodes, tried in order. |
| <img src="docs/screenshots/wallet-manage-cert.png" alt="Checking a node's certificate" /><br/>An `https://` node's certificate, checked before it is pinned. | <img src="docs/screenshots/wallet-cert-changed.png" alt="A changed certificate" /><br/>A pinned node that shows another certificate. |
| <img src="docs/screenshots/wallet-cert-offer.png" alt="The certificate read at the first start" /><br/>The first start on a node not pinned yet: pin it, or use it without checking. | <img src="docs/screenshots/wallet-manage-cert-notpinned.png" alt="A node not pinned yet" /><br/>A node not pinned yet in Manage, and a backup used without checking. |
| <img src="docs/screenshots/wallet-secure.png" alt="Secure wallet" /><br/>A secure wallet from the seed and a passphrase that is never stored. | <img src="docs/screenshots/wallet-sync-hint.png" alt="Sync hint" /><br/>A rescan, with the hint about Remember sync progress. |
| <img src="docs/screenshots/settings.png" alt="Settings" /><br/>Settings: wallet backend, network and privacy, security. | <img src="docs/screenshots/wallet-notice-integrity.png" alt="Integrity check notice" /><br/>A browser connection changed by another program, with Review. |
| <img src="docs/screenshots/settings-tor.png" alt="Built-in Tor" /><br/>The built-in Tor, connected. | <img src="docs/screenshots/settings-tor-installing.png" alt="Installing Tor" /><br/>Download & install Tor, verified against Tor Project's key. |
| <img src="docs/screenshots/settings-tor-blocked.png" alt="Tor blocked" /><br/>A firewall blocking tor, with the file to allow. | <img src="docs/screenshots/wallet-tor-connecting.png" alt="Waiting for Tor" /><br/>A wallet that waits for Tor instead of going direct. |
| <img src="docs/screenshots/startup-bridges.png" alt="Bridges on the first run" /><br/>Bridges on the first-run setup card, while Tor has not connected. | <img src="docs/screenshots/settings-tor-bridges-error.png" alt="Pasted bridges refused" /><br/>Pasted bridges, each problem named by its line. |
| <img src="docs/screenshots/settings-browser-link.png" alt="Browser link settings" /><br/>Connecting Chrome or Firefox, and monero: links. | <img src="docs/screenshots/wallet-send-browser-request.png" alt="A payment request from the browser" /><br/>A payment request from the browser, with its origin. |
| <img src="docs/screenshots/extension-popup.png" alt="The extension popup" width="300" /><br/>The extension popup, which holds nothing. | <img src="docs/screenshots/wallet-send-confirm-request.png" alt="Confirming a browser request" /><br/>A browser request, sent only after Send now. |
| <img src="docs/screenshots/wallet-request-held.png" alt="A held request" /><br/>A request held behind Open it while the form is in use. | <img src="docs/screenshots/wallet-notice-integrity.png" alt="The integrity check warning" /><br/>The integrity check reporting a changed browser connection. |
| <img src="docs/screenshots/settings-enhanced-security.png" alt="Enhanced Security" /><br/>Enhanced Security on Windows, off by default. | <img src="docs/screenshots/wallet-enhanced-security-light.png" alt="Enhanced Security on in the light theme" /><br/>The green border of Enhanced Security, light theme. |
| <img src="docs/screenshots/settings-enhanced-security-linux.png" alt="Enhanced Security on Linux" /><br/>Enhanced Security on Linux, off by default, with what it cannot stop. | <img src="docs/screenshots/settings-no-connection.png" alt="No connection" /><br/>No connection, for a computer that only signs payments. |
| <img src="docs/screenshots/offline-watch.png" alt="Offline signing, online side" /><br/>Offline signing in the watch-only wallet. | <img src="docs/screenshots/offline-review-sign.png" alt="Offline signing, review" /><br/>The payment as the offline computer decoded it, before signing. |
| <img src="docs/screenshots/history-export.png" alt="Export CSV" /><br/>Export CSV: which rows, and whether notes and transaction IDs go in. | <img src="docs/screenshots/add-wallet-encrypted-backup.png" alt="Restoring from an encrypted backup" /><br/>Add a wallet from an encrypted seed backup. |
| <img src="docs/screenshots/settings-update.png" alt="Check for updates" /><br/>Check for updates, only when pressed: a newer release and its page. | <img src="docs/screenshots/wallet-node-pill.png" alt="Node connection details" /><br/>How the node connection is protected, beside the route. |
| <img src="docs/screenshots/settings-price-rates.png" alt="Price rates" /><br/>Price rates, off by default, with what each service learns. | <img src="docs/screenshots/settings-appearance.png" alt="Appearance" /><br/>Dark, Light, Monero, Dreamland, Regal, Sinister, or the system's choice. |
| <img src="docs/screenshots/unlock-light.png" alt="Unlock in the light theme" /><br/>Unlock in the light theme. | <img src="docs/screenshots/wallet-send-confirm-light.png" alt="Confirm in the light theme" /><br/>A confirmation in the light theme. |
| <img src="docs/screenshots/wallet-receive-light.png" alt="Receive in the light theme" /><br/>Receive in the light theme. | <img src="docs/screenshots/wallet-history-light.png" alt="History in the light theme" /><br/>History in the light theme. |
| <img src="docs/screenshots/unlock-monero.png" alt="Unlock in the Monero theme" /><br/>Unlock in the Monero theme. | <img src="docs/screenshots/wallet-history-monero.png" alt="History in the Monero theme" /><br/>History in the Monero theme. |
| <img src="docs/screenshots/wallet-receive-monero.png" alt="Receive in the Monero theme" /><br/>Receive in the Monero theme. | <img src="docs/screenshots/wallet-send-confirm-monero.png" alt="Confirm in the Monero theme" /><br/>A confirmation in the Monero theme. |
| <img src="docs/screenshots/unlock-dreamland.png" alt="Unlock in the Dreamland theme" /><br/>Unlock in the Dreamland theme. | <img src="docs/screenshots/wallet-history-dreamland.png" alt="History in the Dreamland theme" /><br/>History in the Dreamland theme. |
| <img src="docs/screenshots/wallet-receive-dreamland.png" alt="Receive in the Dreamland theme" /><br/>Receive in the Dreamland theme. | <img src="docs/screenshots/wallet-send-confirm-dreamland.png" alt="Confirm in the Dreamland theme" /><br/>A confirmation in the Dreamland theme. |
| <img src="docs/screenshots/unlock-regal.png" alt="Unlock in the Regal theme" /><br/>Unlock in the Regal theme. | <img src="docs/screenshots/wallet-history-regal.png" alt="History in the Regal theme" /><br/>History in the Regal theme. |
| <img src="docs/screenshots/wallet-receive-regal.png" alt="Receive in the Regal theme" /><br/>Receive in the Regal theme. | <img src="docs/screenshots/wallet-send-confirm-regal.png" alt="Confirm in the Regal theme" /><br/>A confirmation in the Regal theme. |
| <img src="docs/screenshots/unlock-sinister.png" alt="Unlock in the Sinister theme" /><br/>Unlock in the Sinister theme. | <img src="docs/screenshots/wallet-history-sinister.png" alt="History in the Sinister theme" /><br/>History in the Sinister theme. |
| <img src="docs/screenshots/wallet-receive-sinister.png" alt="Receive in the Sinister theme" /><br/>Receive in the Sinister theme. | <img src="docs/screenshots/wallet-send-confirm-sinister.png" alt="Confirm in the Sinister theme" /><br/>A confirmation in the Sinister theme. |

## Restore heights

| Seed | Scans from | Reason |
|---|---|---|
| Generated (real or decoy) | The node's tip just before the seed was created (never more than the clock-based chain estimate), minus 720 blocks (about a day) | A fresh seed cannot have earlier history. The margin absorbs a reorganization or a node slightly ahead, and the cap stops a lying node from hiding incoming payments. |
| Imported real | Your choice: full history (the default), a specific block, or now (minus the same margin) | You know the wallet's age, and full history is the safe default. |
| Imported decoy (when creating the vault) | Always the full history | A decoy that hides its own funds defeats its purpose. |
| Added later (restored from a seed or keys, or watch-only) | Your choice: full history (the default) or a specific block | The same rules as an import. A height above the chain tip is refused as a likely typo. |

By default only the seed (or keys) persist, so every unlock scans again from that height. monero-wallet-rpc first
fetches the chain's block hashes up to that height (on mainnet some 20 to 30 MB, from its newest built-in
checkpoint), then every block after it. On a node on this computer a recent wallet syncs in seconds. Through Tor the
same work can take ten minutes, and a wallet restored from its full history takes as long as the node needs, every
time. Settings, Security, Remember sync progress between unlocks (off by default) keeps each wallet's scan in an
encrypted file beside the vault instead, so unlocking continues where the scan stopped. With a duress password, read
what that file shows first ([SECURITY.md](SECURITY.md#remember-sync-progress)). While a rescan runs longer than half a
minute with the setting off, a line under the sync bar says so, and its × dismisses it for good. Switching the
network on the create screen resets generated seeds and heights.

**A later start for an old wallet.** Manage, Backup & keys, *Change* next to the restore height suggests the block just
before your oldest unspent coin, with how many blocks each unlock then skips and how many payments leave History.
Nothing changes until you confirm it. The balance stays the same, because every unspent coin the scan found is in a
later block. There is no suggestion while the wallet is syncing, for about a day after a payment, for a gain of less than
10,000 blocks (about two weeks), or for a watch-only wallet, which cannot tell what was spent.

<p align="center">
  <img src="docs/screenshots/wallet-manage-later-start.png" width="49%" alt="A suggested later start for an old wallet, with the blocks skipped and the payments that leave History" />
  <img src="docs/screenshots/wallet-manage-first-height.png" width="49%" alt="After the change: the first height, and the button that scans from it again" />
</p>

- A payment you sent after the new height with older coins shows its change as received.
- *Scan from the first height again* brings the older payments back. If you restore the wallet from its written seed,
  start from that first height, not from the raised one.
- Xrypt 1.0.9 and earlier do not know the first height, and unlocking the vault there once forgets it. Note it first.

<p align="center">
  <img src="docs/screenshots/wallet-sync-hint.png" width="60%" alt="The sync bar during a rescan, with the hint about Remember sync progress" />
</p>

## Where data is stored

| Path | Contents | Secret |
|---|---|---|
| `%APPDATA%\Xrypt\wallets.dat` (Linux `~/.config/Xrypt/`, macOS `~/Library/Application Support/Xrypt/`) | The encrypted vault, the only persistent wallet data unless Remember sync progress is on. Each save is also written beside the vault as `wallets.dat.replaced-recovery`, which the unlock screen can restore when the vault is damaged or missing. Restore from backup in Settings, and a restore on the unlock screen, keep the file they replaced as `wallets.dat.replaced-<date>` until you delete it in Settings, Vault & backup ([what it shows](SECURITY.md#limits)). A duress wipe shreds all of those and writes a new recovery copy without the wiped profile. | Encrypted (AES-256-GCM, Argon2id) |
| `...\Xrypt\wallets.cache` (only while Remember sync progress is on) | Each wallet's scan, kept between unlocks. Always 128 MiB, one 64 MiB part per password whatever it holds ([what it shows](SECURITY.md#remember-sync-progress)). | Encrypted (AES-256-GCM, keys from the vault) |
| `...\Xrypt\settings.json` | Binary and tor paths, default node and network, refresh and auto-lock intervals, the Tor or proxy choice, hidden amounts, window size | No secrets, plain JSON |
| `...\Xrypt\attempts.json` | The wrong-password count, the Slow down and auto-destroy settings, and a pending change to them | No secrets and no trace of what was typed |
| `...\Xrypt\logs\` | Diagnostic log | Seeds, passwords and keys redacted, and nothing per wallet (no heights, nodes or send events) |
| `%TEMP%\xrypt_*` (one per open wallet) | wallet-rpc's restored wallet files, its log and its ring database, and until it is up its credentials file and the TLS key and certificate of the session | Shredded (overwritten and deleted) at lock and exit, private to your user |
| `%LOCALAPPDATA%\Xrypt\monero-cli\` (Linux `~/.local/share/Xrypt/monero-cli/`, macOS `~/Library/Application Support/Xrypt/monero-cli/`) | `monero-wallet-rpc`, only if Download & install put it there, and `verified-release.json`, the newest release verified here | Not secret (an official, signature-checked binary) |
| `%LOCALAPPDATA%\Xrypt\tor\` (Linux `~/.local/share/Xrypt/tor/`, macOS `~/Library/Application Support/Xrypt/tor/`) | `tor` and its GeoIP files, and the bridge transport `lyrebird` with its `pt_config.json` in a `pluggable_transports` folder, only if Download & install in the Tor panel put them there, and `verified-release.json` as for monero-wallet-rpc | Not secret (Tor Project's signature-checked build) |
| `%LOCALAPPDATA%\Xrypt\tor-data\` (Linux `~/.local/share/Xrypt/tor-data/`, macOS `~/Library/Application Support/Xrypt/tor-data/`) | Tor's own state (consensus cache, guard choice) while the built-in Tor is used | Not secret, but shows that Tor is used on this computer |
| Browser connections and `monero:` links (only once turned on in Settings) | Native messaging host manifests and registry keys naming this Xrypt ([docs/BROWSER-LINK.md](docs/BROWSER-LINK.md#install)) | Not secret, but they show that Xrypt is installed |

On Linux and macOS the `Xrypt` folder is `0700` and its files `0600` whatever the umask (an existing folder is
tightened at startup; installed programs stay executable for you alone), and exports are written `0600` too. A seed backup is written only where other ordinary accounts
cannot read it. On macOS the vault, the Monero and Tor
installs and Tor's state all sit in the one folder `~/Library/Application Support/Xrypt`, since macOS has no separate
local data folder.

A public node's operator can see your IP address and the transactions you broadcast (not the balance or history)
and, with several wallets open, that the same computer is syncing all of them. For privacy, run your own node, or
turn on the built-in Tor (or your own SOCKS proxy) in Settings, so the node sees a Tor exit and not your address.
Deleting `wallets.dat` without a backup of each wallet (its seed, with the passphrase if it has one, or its keys) means
the funds are gone.

## Project layout

```
src/Xrypt.Engine          class library with no UI dependencies, covered by the unit tests
  Vault/                  the two-slot vault file, its cipher, open profiles, the sync cache, wrong-password limits
  Memory/                 pinned and zeroed buffers, RAM sealing, process hardening
  Files/                  owner-only files, atomic replacement, best-effort secure deletion
  Rpc/                    monero-wallet-rpc: launching, authentication, port ownership, the wallet service
  Money/                  amounts, block heights, addresses, monero: links, restore heights
  Provisioning/           verified installers for monero-wallet-rpc and Tor, OpenPGP checks
  Tor/                    the SOCKS-only tor child process
  Browser/                the Browser link protocol, its channel and the browser registrations
  Pricing/                the optional price services
  Logging/                the log, its redaction, a clock that changing the system clock cannot move
src/Xrypt.App             Avalonia 12 desktop program (MVVM with CommunityToolkit.Mvvm)
  Views/, ViewModels/     startup, unlock, create, wallet, settings; the same screens for every profile
  Controls/               icons, QR code view, secret text fields
  Browser/                the Browser link's server inside the program
tests/Xrypt.Engine.Tests  unit tests (vault, deniability, cryptography, parsing, hardening)
tests/Xrypt.App.Tests     the program's platform code: the lock watch of Linux (a private dbus-daemon) and macOS
tests/Xrypt.Chain.Tests   real monero-wallet-rpc on a private regtest chain
tests/Ui.Shared           the end-to-end scenario, shared by the two drivers below
tests/Xrypt.Ui.Headless   runs it in process on Linux with real input and headless rendering
tests/Xrypt.Ui.Windows    runs it against the released Xrypt.exe through UI Automation
extension/                the Chrome and Firefox Browser link extension
installer/                the Windows installers (Inno Setup, WiX), built by the release workflow
tools/UnitRunner          reflection test runner that fails when it discovers no tests
tools/ScreenChecks        renders every screen headlessly and fails on binding errors or a QR mismatch
```

## Building from source

The .NET 10 SDK is required.

```bash
./build.sh                                # restore, build (warnings are errors), unit tests
dotnet run --project src/Xrypt.App        # run the program
```

- **Build telemetry.** Avalonia's build tasks send a usage report from every build unless
  `AVALONIA_TELEMETRY_OPTOUT=1` is set. The build and publish scripts and the workflows set it, together with
  `DOTNET_CLI_TELEMETRY_OPTOUT=1`. Set both in your environment before building from an IDE or with plain `dotnet`.
- **Visual Studio 2026.** Open `Xrypt.sln` and press F5. On Windows, `./build.ps1` does what `build.sh` does.
- **Single-file build** for your platform: `./publish-windows.ps1` or `./publish-linux.sh`, or
  `dotnet publish src/Xrypt.App -c Release -r <win-x64|linux-x64|osx-x64|osx-arm64>`.
- **Windows installers.** `tools/build-installers.ps1` builds the setup program (Inno Setup 6) and the MSI (WiX Toolset 3)
  from a `win-x64` zip ([RELEASE.md](RELEASE.md#windows-installers)). The release workflow builds both with it and
  test-installs each.
- **UI snapshots** (every screen, a zero-binding-error check, and a QR round trip with `zbarimg`):
  `dotnet run -c Release --project tools/ScreenChecks -- ui-snapshots`.
- **Integration tests** against a real `monero-wallet-rpc`, most quickly on a private regtest chain, are described
  in [STAGENET-TESTING.md](STAGENET-TESTING.md#integration-tests-on-regtest).
- **End-to-end tests** of the whole program through its interface (create, duress, receive, send, history, a second
  wallet, contacts, a two-recipient send), on Linux in process and on Windows against the released exe, are
  described in [STAGENET-TESTING.md](STAGENET-TESTING.md#end-to-end-tests).

The archives and the Windows installers of a release can be built again from its tag and compared byte for byte
([RELEASE.md](RELEASE.md#reproducible-archives-and-installers)).
CI (GitHub Actions) runs all of the above on every push: unit tests on Linux, Windows and
macOS, the regtest integration and end-to-end tests on Linux, the UI smoke test, and the Windows end-to-end test of
the published exe. A release is drafted only after that Windows test passes on the exact zip being released (see
[RELEASE.md](RELEASE.md#automated-releases)).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "The wallet could not start" banner | Xrypt cannot find or start `monero-wallet-rpc`. Open Settings, set the binary path (or use Download & install), press Test, then Retry. |
| "Another program is answering on the wallet backend's port" | Something else took the random port before wallet-rpc could. Close other wallet software and press Retry, since a fresh port is chosen each time. |
| Stuck on "Reaching the node" | The node is down, still syncing, or on the wrong network. In Manage, Node, press Test, or switch the wallet to another node ([Add, switch and manage wallets](#add-switch-and-manage-wallets)). A node that does not answer at all holds that wallet's monero-wallet-rpc up for minutes. Switching to another node then restarts it, which takes up to half a minute. |
| "The certificate of this node changed" | The node's certificate is not the one pinned for it, or not the one it showed when the wallet started: renewed, replaced, or someone posing as the node. Nothing syncs from it, and after about a minute the wallet moves to a backup node. Get the new fingerprint from the node's operator, compare it in Manage, Name & node, then press *Trust the new certificate*, or *Remove the pin* (*Use without checking* for a node not pinned yet) ([Pin a node's certificate](#pin-a-nodes-certificate)). |
| "The certificate of the node could not be read" | The wallet's `https://` node is not pinned yet, so its certificate is read before the wallet connects to it, and that failed: the node is down, out of reach by the wallet's route (Tor or your proxy), or showed no certificate. Nothing connected to it. Check the node and press Retry, or pick another node in Manage, Name & node. A node you pin, or choose to use without checking, is not read at the start ([Pin a node's certificate](#pin-a-nodes-certificate)). |
| "The vault is full" | One password's profile has to fit in 256 KiB. Hundreds of wallets, contacts and notes fit, but not without limit. Remove some (long notes first) and try again. Nothing was written. |
| "Your firewall or security software is blocking tor" | Allow the `tor` file named in the message to make outgoing connections (Windows Defender Firewall, or your security product), then press Start or restart in Settings. |
| "Tor is connecting" never finishes | Settings, Network & privacy shows Tor's own progress. A network that blocks Tor needs bridges: under BRIDGES in the Tor panel pick obfs4, Snowflake or meek, or paste bridges, and press *Use these bridges*. If one type does not connect, try another, or other bridges ([Route everything through Tor](#route-everything-through-tor)). |
| Screen animations are unwanted | On Windows, Xrypt follows Settings, Accessibility, Visual effects, Animation effects. On any system, start it with the environment variable `XRYPT_REDUCE_MOTION=1` to turn animations off (`0` turns them on). |
| A local node stops working with Tor on | A node at `127.0.0.1` is reached directly. A node elsewhere on the local network goes through Tor, which cannot reach private addresses, so use its public address or choose Direct for it. |
| A watch-only balance looks too high | A watch-only wallet sees what it receives but not what was spent (that needs the spend key), so its figure is labeled *received*. Importing key images subtracts what was spent ([Sign payments offline](#sign-payments-offline)). |
| An imported wallet shows a zero balance | A wrong seed offset, the wrong network, or a *Scan from* choice that is too recent. Import again with Full history and compare the derived address at the confirmation step. |
| The balance says maturing | Fresh coins and change need 10 confirmations (about 20 minutes) to unlock, and mining rewards need 60 (about 2 hours). |
| Send fails with "The spendable balance does not cover the amount and the network fee" | The amount plus the exact fee exceeds what is unlocked. Lower the amount or wait for funds to mature. |
| A broadcast failed or was interrupted | The message shows the transaction id. Check History (or an explorer) before trying again, so you do not pay twice. |
| History shows a payment as "Not seen" | This wallet sent it and does not see it at its node: the node dropped it, never got it, or hides it. It may still arrive, so look up the transaction id in a block explorer, or switch to another node, before you pay again. |
| A forgotten vault password | It cannot be recovered by design. Restore each wallet into a fresh vault from its 25-word seed (with the passphrase, if it has one) or its keys. |
| A forgotten seed offset passphrase | It cannot be recovered, and the 25 words alone open a different wallet. That is Monero's design. |
| Log files (`.../Xrypt/logs`) | Safe to share in a bug report, since they hold no seeds, passwords, keys, nodes or per-wallet details. Read them through before posting anyway. |

## Questions

**Where can Xrypt be downloaded?**
Only from this repository's releases, checked against that release's `SHA256SUMS`. Xrypt has no website and no app
store listing, so a copy from anywhere else is not this program, whatever it calls itself. [Verify a download](#verify-a-download)
shows how to check the signature of `SHA256SUMS` first, and then your file against it.

**Why supply `monero-wallet-rpc` yourself?**
Because a wallet's bundled copy of a cryptographic binary should not have to be trusted. You download it from
getmonero.org, verify the signature yourself, and the program only drives it. The built-in Download & install fetches
the same official build and verifies it the same way (Monero's release signature and checksum) before installing it.
Xrypt never bundles one.

**Can the decoy be detected?**
Not from the vault file, and not from the decoy's own contents. The slots have equal size, are padded, are placed at
random and decrypt to the same shape, and an unused slot is random noise. That holds however many wallets and
contacts each profile has. What remains is operational security (a bank statement showing 10 XMR bought while the
decoy holds 0.1 gives it away) and the limits in [SECURITY.md](SECURITY.md#limits), notably copies of the vault taken
at different times.

**Why is Tor not bundled in the release?**
For the same reason monero-wallet-rpc is not: a wallet's copy of someone else's network binary should not have to be
trusted. Download & install Tor fetches Tor Project's own build and installs it only after Tor Project's signature and
the checksum verify, and Settings can point at a tor you installed yourself.

**Does Monero need coin control?**
Less than Bitcoin does, because ring signatures and stealth addresses already hide from everyone else which outputs a
transaction spends. The recipient of a transaction that combines several of your coins still learns that they belong
together, and freezing keeps a coin you want separate out of it.

**Can it be used on mainnet?**
Yes, within one rule ([SECURITY.md](SECURITY.md#before-you-trust-it-with-real-funds)): Xrypt is an unaudited beta: use
it on mainnet only with an amount you can afford to lose, after a full run on stagenet, until it has had an
independent audit. Sending and
receiving have been tested on mainnet with real funds, but that is not an audit. Keep every 25-word seed backed up
offline. How much to put in is your decision.

**Can a transaction key be used to spend?**
No. A transaction key proves one specific payment and nothing else. Never share the 25-word seed or the spend key,
and, for privacy, not the view key either.

## Planned work

- A second reviewer for each release (each one has a recorded self-review, which is not an audit)
- Hardware wallets (Ledger and Trezor through monero-wallet-rpc)
- Enhanced Security on macOS
- The Browser link on the Chrome Web Store, signed and updated by the store
- An independent, professional security audit

## License and credits

Review, issues and pull requests are welcome, since more eyes on a self-custody wallet are the point of publishing
it. For anything security-sensitive, use the private reporting process in
[SECURITY.md](SECURITY.md#reporting-a-vulnerability) instead of a public issue. Release notes are in
[CHANGELOG.md](CHANGELOG.md), and the library's public API in [PUBLIC-API.md](PUBLIC-API.md).

Xrypt is licensed under the [BSD 3-Clause License](LICENSE), the license Monero's own wallets use, and is provided as
is, without warranty. The libraries built into it, and the code it adapts from Monero and from an Argon2 library,
keep their own licenses (see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)).

Xrypt is built on the official Monero tools (`monerod`, `monero-wallet-rpc`) and drives them instead of reimplementing
Monero's cryptography. The interface is built with [Avalonia](https://avaloniaui.net/), and QR codes come from
[QRCoder](https://github.com/codebude/QRCoder). Screenshots are rendered from the program's real views with demo data
on stagenet.

Xrypt runs on your computer only. It has no service, no fee, and no mixing.
