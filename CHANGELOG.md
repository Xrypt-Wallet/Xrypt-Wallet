# Changelog

Each release has a section headed by its version. The release workflow copies that section into the
release notes.

## 1.1.2

Still a beta and unaudited. This release fixes what a second review of the whole program found, most of it in Enhanced
Security, the duress password, payments during a scan, and what stays in memory.

The vault file format is unchanged, and 1.1.1 and 1.1.0 open the vaults this release saves. After the update, open the vault
once with each of its passwords, but not with a duress password that erases the real wallet (see README, *Upgrading an
existing vault*).

### Added
- A payment you sent that your node does not list is shown in History as "Not seen", with its transaction ID, and named on the
  Send tab.
- On a first run, bridges can be chosen before Tor is installed.

### Changed
- Review, Send max and Send now wait until the wallet has finished its scan, and the message says how far it is.
- Automatic destroy counts wrong passwords from the moment you turn it on. Earlier ones no longer count toward it.
- On Linux with Enhanced Security, no wallet opens when Xrypt cannot keep other programs out of its memory, or when it can tell
  that it runs in a container of your own account. A notice says why and how to go on. SECURITY.md names the kind of
  container it cannot tell.
- Ctrl+L (Cmd+L on macOS) locks from every screen, Settings, Add wallet and open sheets included.
- A `wallets.dat` that is a link is refused with an explanation. Link the data folder instead.

### Fixed: money
- While a wallet scanned what it had missed, the balance could count coins that were already spent, and the same payment could
  go out twice.
- History no longer calls a payment *Failed* when the node has dropped it. It reads "Not seen", because it may still arrive, and
  the Send tab says so before you pay again.
- History shows the right amount for a payment that was still waiting for its block when the wallet was unlocked.
- A payment under review is no longer sent through a wallet that restarted in the meantime.
- *I checked it* finds a payment that did leave, and says so.
- A call that monero-wallet-rpc refuses by mistake is sent again, so a payment no longer fails with "401 Unauthorized".
- The amount from a payment link goes away when you pay someone else instead.
- A Send max that is cut off no longer lists transactions that were never sent. The message names only the one that may have
  left.
- After a restart of the wallet, such as a change of node, Receive keeps the address it showed. Before, it went back to your main
  address. A new address that arrives after you changed the account no longer takes the place of the one shown.
- A payment proof no longer keeps the key or the recipient of an earlier payment. *Use the most recent send* fills in the
  recipient too.
- Confirmations on Coins, in Pick coins and in the details of History follow the wallet, and a renamed address shows its new name
  on Coins at once.

### Fixed: duress password and vault
- After an unlock with a duress password that erases the real wallet, the times of the files no longer show it. The same goes
  for a password change on the lock screen and a restore that fails.
- Opening Settings while a password is being checked can no longer bring back what a duress password erased, or undo a password
  change.
- A password change that fails after a duress password was typed still erases the real wallet on disk.
- Updates from now on add nothing to the vault that would show a decoy which was not opened since.
- After a duress unlock that could not write the vault, a restore or an exported backup no longer keeps the erased wallet.
- Restoring a backup no longer overwrites a vault that a first setup cut short had left under a temporary name. The vault is
  kept under a dated name, which the message gives.
- Manage names what restores a wallet by its kind: the seed, the seed with its passphrase, or the address and keys. Before, it
  said that the seed alone was enough, also in the question before a removal.
- With `settings.json` and the vault file both lost, a new vault can be made with your own monero-wallet-rpc from PATH.
- *Delete kept copies* leaves a backup alone that is a hard link to such a copy.
- On Windows, a read-only `attempts.json` no longer keeps the right password out, and a read-only `wallets.dat` is saved and
  erased as it should be.
- A copy of the old vault left by a crash right after a save is removed at the next start.

### Fixed: memory and locking
- A seed or key that was shown no longer stays in the memory the program draws text with after it is hidden, after a lock, or in
  the session of the other password. SECURITY.md names the copies that stay out of reach.
- A lock, a sleep, a removed wallet, a newly created vault and a password change on the lock screen overwrite the seeds, keys and
  file passwords they no longer need.
- The seed, the keys of a wallet and file passwords are cleared from the network buffers they pass through on the way to
  monero-wallet-rpc and back. SECURITY.md says when a copy can still be left.
- A sleep that comes while a lock is still finishing clears the vault key before the computer sleeps.
- When the computer goes to sleep, Xrypt answers in time also while a save still writes to a slow disk. The key is then cleared as
  soon as that write ends.
- A change that waited to be saved at a lock or a sleep is reported as saved only when it is on the disk.
- A lock no longer waits for a drive that stopped answering while the files of a secure wallet are saved.
- Creating a vault from your own seed no longer starts checking the seed after the screen has locked.
- When the system refuses the memory for a password check, Show seed, Show wallet info, Remove, Sign and Save encrypted backup
  say so. Before, the program ended.
- On Linux, the lock at a session lock or sleep survives a restart of the system's message bus, and Xrypt says so when it stops
  working.
- After a wrong password you can type the next one right away. The keyboard focus stays on an open sheet when the button that had
  it goes away, and Settings close with Esc as soon as they open.

### Fixed: network and settings
- A node that stops answering is left for a backup after about a minute, also when it hangs or its computer is off. Switching
  away from it works within half a minute and keeps the scan once the first one was done.
- *Save changes* takes bridges picked in the Tor panel along, and Tor does not start without them.
- When `settings.json` and the vault file are both missing and a copy of the vault is left, Tor waits and the settings are
  reviewed first.
- Saving Built-in Tor while a wallet is open says that the wallet keeps its connection until you lock, also while Tor is not
  installed or waits for its bridges. The bridge panel no longer says that Tor starts while No connection is on.
- Test and the startup screen call a node usable without a confirmed certificate only when it showed one.
- Saving another connection ends downloads, update checks and price requests that used the old one.
- A new wallet on a node with its own certificate starts near the current block again instead of scanning the whole chain.
- Text that a node sends in place of an answer is cleaned and shortened before it is shown.
- Settings cannot be closed while they change the vault, a save that fails leaves no new choice in use, and changes made while
  the password is checked are not saved unchecked.
- A restore, an export or the deletion of kept copies stops when a lock closed Settings in the meantime.
- A lock or a failed start while the wallet restarts no longer loses the scan, and neither does another program that holds
  `wallets.cache` for a moment.
- Two open secure wallets can no longer save under the same name in the same folder and write over each other.

### Fixed: Enhanced Security
- When no wallet can open, checking a seed, keys or a passphrase no longer says that what you typed is wrong.
- On Linux, a permission to read Xrypt's memory that a program left behind while Xrypt started is taken back at the restart. On a
  system that hides processes (`hidepid`), the message names the reason.
- On Windows, pen and touch messages from other programs are dropped also when they arrive as a move or over the window's edge.

## 1.1.1

Still a beta and unaudited. This release fixes what a review of the whole program found after 1.1.0.

The vault file format is unchanged, and 1.1.0 opens the vaults this release saves.

### Added
- Settings, Vault & backup can delete the vault copies that a restore kept. A restore now says what such a copy can show.

### Changed
- Review and Send max wait until the wallet has looked for payments that wait for a block.
- *I checked it* asks for a second press unless History lists the payment as sent.
- A secure wallet keeps the password of its files (never the passphrase or seed) in memory until that look is done.
- The documents say how to allow Xrypt on macOS 15 and later, that `publish-windows.ps1` does not give the bytes of a
  release, and what stays on a disk whose folders cannot be flushed.

### Fixed
- After a lock, a payment still waiting for its block could be missing from History and its coins counted as unspent, so it
  could be paid twice. The wallet now looks for waiting payments again before it shows Synced.
- After `settings.json` was lost or damaged, Tor no longer starts without bridges, also after a restart or after Settings are
  saved, until you choose bridges or none.
- On Linux, a middle click in a password field pastes the selected text and not the clipboard.
- A duress wipe that could only be written as Xrypt closed no longer leaves its setting readable with the duress password.
- On macOS, monero-wallet-rpc and tor installed by Xrypt start again after a restart. An install that had stopped working is
  repaired without a new download.
- A second launch no longer changes the vault files or file permissions of the running copy.
- An `https://` `.onion` or `.i2p` node with its own certificate is now asked for its height, so the sync line shows progress
  and the wallet reaches Synced.
- The warning about a payment to check names the account to look in, and a failed Send max names the transactions that may
  have left.
- A payment link without an amount no longer keeps the amount of the link before it.
- A payment opened while a certificate choice is being saved no longer loses its backend, and a node change during a restart
  of the wallet is refused instead of saved and not used.
- While your vault file is missing and a copy of it is still here, the connection can no longer be changed without the
  password, and a payment link waits for the unlock.
- Opening Settings on the startup screen now stops its node check.
- Settings no longer open during the seconds a new vault is being written, which threw away changes.
- A wallet that finishes adding while Settings are open is now shown when you close them.
- An encrypted backup that needs more memory than is free shows a message instead of ending the program.
- If the choice of monero-wallet-rpc cannot be saved, the startup screen says that, and no longer that the install failed.
- Settings no longer calls a browser connected when Xrypt does not answer it.
- The notice about unreadable settings names `settings.json.bad` only when that copy was made.
- A long payment link with many accented or non-Latin characters now reaches Xrypt.
- On macOS, the lock screen and the tooltips name Cmd shortcuts.
- On Windows, a warning about ending backends with the program is logged once.
- The product code of the .msi now also covers its icon.

## 1.1.0

Still a beta and unaudited. The Windows and macOS downloads can now be built again from their tag and compared byte for byte
with the published files, as the Linux archive could since 1.0.10.

Vaults and settings are unchanged, and 1.0.10 opens them.

### Added
- `tools/verify-reproducible.sh` rebuilds a published Linux archive, macOS archive or Windows zip from its tag and names any
  file that differs. It needs Linux, git and Docker.
- `tools/build-installers.ps1` builds the setup program and the .msi from the Windows zip, so they can be built again and
  compared as well. It needs Windows and the versions of Inno Setup and WiX that the release notes name.
- CI builds every archive and both installers twice and compares them, and no release is drafted unless they match.
- When the vault file is missing and you choose *Set up a new vault instead*, the next screen has a Back button to the lock
  screen, where the copy of your vault can still be restored.

### Changed
- All three programs are compiled on Linux, in the same .NET SDK image. Before, the Windows program was compiled on Windows
  and the macOS one on a Mac. The macOS package is still a native Apple Silicon build with an ad hoc signature, and the build
  checks that signature. It was not started on a Mac before this release.

## 1.0.10

Still a beta and unaudited. This release adds offline signing, shortens the scan of old wallets, erases the memory a
key derivation used, brings Enhanced Security to Linux for memory, and makes the Linux archive one that anyone can build
again and compare.

**Going back to 1.0.9.** Vaults stay readable by 1.0.9. It does not know two things 1.0.10 stores: opening a vault there
once forgets the first restore height of a raised wallet (note it first), and it ignores *No connection* and would
connect.

### Added
- Offline signing (Tools, Offline signing). A watch-only wallet prepares a payment, a computer without a connection
  reviews and signs it, and the watch-only wallet sends it. The review shows what the signing computer decoded from the
  payment itself. A payment whose change does not return to an account saved in the vault, whose amounts do not add up,
  that is locked until later, or that carries unknown extra data is not signed. Signing needs monero-wallet-rpc 0.18.5.3 or
  later. One recipient for each payment.
- A watch-only wallet can import key images from the full wallet and then sees what was spent. All of them go to the
  node, so the import runs only with your own `monerod` on the same computer.
- *No connection* in Settings, Network & privacy. Xrypt then contacts nothing, and wallets open without a node. A wallet that
  is already open keeps its node until the lock and moves to no other, and downloads under way end.
- Enhanced Security on Linux, off by default, for memory only. Other programs of your account can then not read the memory
  of Xrypt or its wallet backend, or get into Xrypt through the diagnostics port of .NET. The backend and its configuration
  are handed over in sealed memory, so no program can change them on the way, and a backend that cannot be protected is not
  used: the wallet then does not open and says why. It takes effect after a restart,
  and Xrypt then shows its own window for choosing files. It does not cover the screen or the keyboard, and it does not
  stop root or a program that got in before Xrypt closed itself. It has not been tried on a full GNOME or KDE desktop.
- The wallet info suggests a later restore height that keeps every unspent coin, so an unlock without Remember sync
  progress scans less. Nothing changes until you confirm. A raised wallet keeps its first height and can scan from it
  again in one press.
- `tools/verify-reproducible.sh` rebuilds a published Linux archive from its tag and names any file that differs. The
  release builds that archive in a .NET SDK image pinned by digest, and CI builds it twice and compares. Windows and
  macOS builds are not claimed to be reproducible.
- Each release carries a self-review record in `docs/reviews/`: what was reviewed, by whom, and what was not tested. It
  is not an independent audit.
- `docs/AUDIT-SCOPE.md` sets out what an independent audit would look at. None has been done.

### Changed
- The memory used to derive a key from a password is erased as soon as the key is made, also when it fails part of the
  way. Before, a library left copies of the password and its working memory for the system to reuse. Argon2id is now part
  of the program, adapted from that library, which only the tests still use. Vaults, seed backups and kept wallet files
  are unchanged.
- Raising a restore height is refused while the coins cannot be read, and warns again if they changed since the first
  press.
- The recovery copy of the vault is now equal to the vault instead of one save older. The two files together no longer show
  which password was used last, which could give a second profile away. Restoring it no longer loses the last change.
- An `.onion` node is refused with *Direct*, and an `.i2p` node with *Direct* and the built-in Tor, because the name would go to
  the local DNS server or an exit relay. Your own SOCKS proxy still carries both. On a system that sends all traffic through
  Tor by itself, enter Tor's SOCKS address in Settings.
- A `monero-wallet-rpc` that lies beside Xrypt is no longer used. Install it from Settings, or enter its path there.
- A changed node certificate now shows as a warning instead of an ordinary notice.
- Messages say more clearly what to do next: when a vault is damaged and has no copy, when a node is lost, when a seed is
  imported before the wallet backend is installed, and when a payment is not signed.

### Fixed
- A payment to an address far past the last one known could be missed when a wallet was restored, because the scan could
  start before the recorded addresses were back.
- Input after the idle time was over could still postpone the idle lock for a moment, so the first move of the mouse
  after a sleep could keep a wallet open when no sleep or session lock notice had arrived.
- The mouse wheel, and input in Xrypt's own file window (Enhanced Security on Linux), did not count as use, so a wallet
  could lock while you chose where to save a file.
- monero-wallet-rpc looked up a mistyped or made-up address as a name in DNS, outside Tor and the proxy and also with no
  connection. Xrypt now checks every address before it pays to it or checks a signature against it.
- A duress wipe that was stopped halfway, in an unlock or in a restore of the recovery copy, could leave an older copy of the
  real profile on the disk for good. The copies are now removed first, and a stopped wipe completes at the next use of the
  duress password.
- When `wallets.dat` was gone, Xrypt offered a new vault, and that vault then replaced the last copy of the old one. The lock
  screen now offers the copy, and a new vault or a restored backup leaves it in place under a dated name.
- After a restore of the recovery copy failed, the button to try again went away only for a duress password.
- A clock that was set while Xrypt ran could make a second start on Linux take the first for a crash and end its wallets.
- The warning about a contact named in a payment request stayed away when any contact's name was cut inside an emoji.
- A right-click payment in a frame that never loaded named the page around it.
- After an address on the clipboard was swapped, the watch stopped at the first swap and said "cleared" also when the clearing
  had failed. It now runs for the full time and says so when the other address may still be there.
- Results under Tools stayed when the text they were made from was changed.
- *Save here anyway* stood outside the cloud backup warning.
- A note could still become a formula in an exported CSV file in spreadsheets that separate columns with a semicolon.
- History kept showing a payment as locked by its sender after the lock had ended.
- A payment, sweep or other call that ran into the five-minute limit of the backend ended without a message.
- On Windows, the installers refused to work when a packaged app had been given access to `AppData`.
- A download that broke off was reported as a fault of the install folder.
- A program reached through two links could be checked at another place than the one it ran from (Linux and macOS).
- A damaged settings or wrong-password file, or a damaged answer of a price or update service, with text that is no valid
  Unicode could stop the start or the check.
- Settings that could not be saved were still used until the next start.

### Tests
- The idle lock decision and the Linux checks of the Browser link, with real processes, are now tested.
- The Windows end-to-end run checks that monero-wallet-rpc answers nothing in plain HTTP.
- The oldest accepted monero-wallet-rpc, 0.18.5.1, was checked with certificate pinning and the TLS options.
- `tools/verify-release-signature.sh` takes the version and refuses the signed list of another release. With `--files` it
  also refuses hidden files, folders and links that the list does not cover.
- A release is drafted only when no CI run of its commit failed or is still going, not as soon as one of them passed.

## 1.0.9

Still a beta and unaudited. This release fixes issues confirmed in 1.0.8. It moves the vault to a checksummed format
that tells a damaged file from a wrong password and keeps a recovery copy, authenticates the wallet backend and a live
node switch, tightens the Browser link and the installers, and raises the floor for new passwords.

**Export a seed backup of every wallet before upgrading.** The first successful unlock on writable storage upgrades
the vault to format 2. Xrypt 1.0.8 and earlier cannot read a format 2 file. A vault on read-only media stays
format 1.

### Fixed
- A damaged vault file is told apart from a wrong password. Format 2 adds a checksum over the whole file, checked
  before any password is tried. A file that fails it is reported as damaged, never counts toward the wrong-password
  slowdown or auto-destroy, and is never opened by force. In a format 1 file, damage to a slot can still look like a
  wrong password until the first unlock upgrades it.
- A correct password on a slot whose contents cannot be read (written by a newer version) no longer counts as a
  wrong password.
- A restore of the recovery copy with a duress password that wipes, when the restore could not be written, no longer
  leaves a copy from which the wiped profile could be restored, and the wiped slot in the damaged vault file is
  overwritten too, since the pending wipe does not survive a restart.
- A file that is not a vault at all, whatever its fifth byte, is treated as damaged and the recovery copy is
  offered; only a real vault of a newer format asks to update Xrypt.
- A save no longer fails while another program holds the recovery copy open.
- After a duress wipe the folder holds a recovery copy again, written from the wiped vault, so it shows the same
  files as after a normal unlock. The cases that still differ are listed in SECURITY.md under Limits.
- A node switch on a running wallet no longer tells monero-wallet-rpc to accept any certificate from an `https://`
  node. A pinned node is sent its pin, and an `https://` node on another computer whose certificate has not been
  read is refused for a live switch and takes the restart that reads it. Only a node you chose not to check, a node
  on this computer and an `.onion` or `.i2p` node go unchecked. The desktop program already restarted for pinned and
  first-read nodes and still does.
- monero-wallet-rpc's own RPC is served over TLS under a certificate made for each session, the only one the
  program accepts, so a program that takes the backend's port gets no request. Digest credentials are still
  required. The key and certificate are shredded with the credentials file once the backend is up.
- On Windows the port-owner check refuses another program listening on all addresses beside the backend, as Linux
  and macOS already did.
- *Check spent outputs again*, which sends every key image to the node, runs only when the program on the node's
  port is `monerod`, not any program of your account.
- The Browser link's pairing question expires after 60 seconds and is cleared at a lock, an idle lock and a switch
  of wallet or profile. It is asked only while a wallet is open.
- A `monero:` link, which any program can send, fills nothing in Send until *Open it* is clicked, also when the form
  is empty.
- The native host of the Browser link answers only when a browser started it. On Windows the parent must be
  `chrome.exe`, `msedge.exe`, `brave.exe` or `firefox.exe` with its maker's valid signature, so an unsigned Chromium
  build is refused; on Linux and macOS the parent's file name is compared. The extension is unchanged.
- On Linux and macOS the Browser link's channel serves only Xrypt's own program file, and the native host and a
  second launch send only to a copy running from their own file. Two copies of Xrypt installed in different places
  no longer hand links to each other.
- A flood of Browser link requests no longer starts a program for each: the running program accepts at most 20
  requests a second, and one native host at a time starts the program. The host that starts it holds
  `host-start.lock` in the data folder, a lock that a thread ending cannot abandon, and lets go when the start fails.
- On Linux the Browser link accepts Chrome, Chromium, Edge and Brave under their Linux program names, and Chromium on
  macOS (docs/BROWSER-LINK.md lists them).
- On Linux, after Xrypt or the browser is updated while it runs, the Browser link stays refused but says why:
  "Xrypt or the browser was updated since it started. Restart it to use the Browser link."
- An extension not yet allowed gets one fixed answer whether a wallet is open or not.
- A site with an internationalized name is shown in its ASCII and Unicode forms, and a name that mixes alphabets in
  one label is refused. Latin with Han, kana or Hangul in one label is accepted.
- The Tor and monero-wallet-rpc installers refuse a validly signed release list that is older, by version or by
  signature time, than one verified on this computer before (kept in `verified-release.json` in the install
  folder).
- An installed binary is hashed through a handle held open through its trial run and again after it is moved into
  place, and `install.json` records that hash.
- The log is opened without following a link at its name (`O_NOFOLLOW` on Linux and macOS; a symbolic link or
  junction is refused on Windows).
- The 24-hour wait before a weaker wrong-password setting applies can no longer be cut short by moving the clock
  forward while Xrypt runs. After a restart the remaining wait still follows the clock.
- The lookalike warning compares four characters at each end of an address instead of three. The odds given in
  SECURITY.md were wrong and are corrected.
- A wallet-rpc answer with `null` where a list belongs is reported as an error instead of stopping the program, and
  a proxy or node value that begins with `--` is refused instead of being written as an option.
- A prepared payment or sweep that comes back without its transaction hash or key, and a broadcast answered without
  a transaction hash, are reported as errors instead of being taken for success.
- The port-owner check on Linux names every process that holds a listening socket, not only the first one found.
- A password change is held to the same total key derivation work as an unlock, so a vault file with hostile
  settings cannot make it run for twice as long.
- On Linux and macOS the `wallet` and `ringdb` folders of a session are created `0700` themselves, whatever the
  umask.

### Added
- A recovery copy of the vault, `wallets.dat.replaced-recovery`: the version before the last save. When the vault is
  damaged, the unlock screen offers *Restore previous copy and unlock*, which needs a password of that copy, counts
  like any unlock and can lose recent changes. A password change retires the copy.
- The payment review asks before sending to an integrated address (106 characters): a note suggests a subaddress,
  and *Send now* stays off until *Use integrated address* is pressed.
- `MoneroWalletService.SetDaemonPinnedAsync(address, pin)` and `MoneroRpcClient.SetDaemonAsync(address, trusted,
  trust)` for a live switch under a pin (PUBLIC-API.md).

### Changed
- New and changed passwords, the duress password included, must be rated Fair or better (about 40 bits by the
  meter's estimate; the floor was Weak, 28 bits). Existing passwords still unlock and are not forced to change.
- A vault file whose Argon2 settings ask for more than 1 GiB of memory, or more than 2 GiB of memory times passes,
  is refused, which bounds the work of one unlock. Xrypt's own settings (256 MiB, 4 passes) are unchanged.
- Engine callers pass the unlock limiter to `VaultStore.ChangePassword` and handle its `PasswordCheck` result, as
  for `VaultStore.RecoverSession`. The other password methods of the engine are still counted by the caller.
- `MoneroWalletService.SetDaemonWithoutCertificateCheckAsync` takes the open wallet's `WalletCredentials` and refuses
  an `https://` node on another computer that wallet has not marked to use without a check (PUBLIC-API.md).
- Removed the obsolete engine method `MoneroWalletService.SendAsync`. Validate the address and checksum, call
  `PrepareSendAsync`, review the payment, then broadcast with `RelaySendAsync`.
- Simplified desktop status labels and prompts. The spendable balance appears in Coins.
- README.md and SECURITY.md say that the vault key is sealed in memory on Windows only, that the Argon2 library's
  copy of a password cannot be zeroed, that no revocation check is made for downloads and why, and that the one
  cryptographic primitive written for the program is a Keccak-256 for address checksums.
- The release workflow can check a draft before it is published: a manual run with `check_draft` from the default
  branch, at the commit the draft was built from, fails unless the draft holds a `SHA256SUMS.asc` that verifies over
  `SHA256SUMS` with the release key (RELEASE.md). It checks that signature only.

### Known limitation
- The parent check of the Browser link compares only a file name on Linux and macOS, and on every system a program
  running as you can start the real browser with an extension of its own. The pairing question remains the step a
  person answers.
- `verified-release.json` is not signed, so a program running as you can edit or delete it.
- The checksum of the vault detects damage, not tampering: someone who can write the file can recompute it.
- *Check for updates* is not authenticated. A hostile network can hide a newer version or name one that does not
  exist. It installs nothing, because nothing is downloaded.

## 1.0.8

Still a beta and unaudited. This release lists the public nodes by how they are authenticated and starts a new
mainnet wallet on an onion or https node, locks the wallet at a session lock or sleep on Linux and macOS too, adds an
encrypted seed backup and asks before a backup lands in a folder a cloud service syncs, makes Send and the payment
review clearer, also to screen readers, and adds a Check for updates button.

### Fixed
- The node pickers say how each public node is reached: `.onion` nodes first, then `https://` nodes, then the
  `http://` ones under *Plain http (not authenticated)*. Choosing or typing a plain `http://` node shows a closable
  note on what anyone carrying the connection (a Tor exit relay, your network) can do. The `.onion` and `https://`
  nodes that Cake Wallet and SethForPrivacy publish are listed, the `.onion` ones while the route is Tor or a proxy;
  an `https://` preset is read at first use and offered a pin, like a typed address. A new mainnet wallet starts on
  the Cake Wallet `.onion` node on the built-in Tor, and on its `https://` node otherwise, unless it starts from a
  node you chose: the node of the wallet on screen, or a default node set in Settings. Wallets keep the node they
  have.
- The two Rino nodes are removed: their addresses no longer exist. A wallet saved with one keeps it as a typed
  address.
- Linux and macOS lock the wallet when the session locks or the computer goes to sleep, as Windows did. On Linux
  Xrypt listens to logind and the screen savers on D-Bus (a screen saver that only blanks counts) and holds a sleep
  delay lock until the wallet is locked; on macOS it observes the screen-locked and will-sleep notifications.
  Settings names any part the system does not report, and the idle lock works regardless.

### Added
- An encrypted seed backup, next to the plain one: the words sealed under a passphrase typed twice, with the
  vault's Argon2id and AES-256-GCM, so the file can sit in a synced folder. Add a wallet restores it (*From an
  encrypted backup*), and its layout is in PUBLIC-API.md so it can be opened without the program.
- Saving a seed backup into a folder kept in sync by OneDrive, Dropbox, iCloud Drive, Google Drive, Box, Nextcloud,
  ownCloud, MEGA, Insync or an rclone mount asks first, before anything is written: *Choose another folder*, *Save
  encrypted instead* or *Save here anyway*. Export CSV asks the same about its file. The check reads only local
  settings and the mount list.
- The wallet header shows how the node connection is protected, beside the route: `HTTPS · PINNED`,
  `HTTPS · READ THIS SESSION`, `HTTPS · NOT CHECKED`, `HTTP · PLAIN`, `ONION`, `I2P` or `LOCAL`. Pressing it
  explains the state and opens Manage, Name & node, which shows the same words.
- *Check for updates* in Settings, under About: each press asks GitHub once for the latest release of the official
  repository, over the wallet's route (Tor or the proxy, or direct when you chose Direct), and says whether a newer
  one is out, with a button to the release page. Nothing checks on its own, and nothing is downloaded.

### Changed
- A saved contact shows as a *Saved contact* badge, only for an exact address match, and the words a payment request
  writes about itself sit in a quote block under who says them ("shop.example says:"), marked as not checked by
  Xrypt, in Send and in the review. A request whose words name a saved contact but pay another address is called out
  in the lookalike warning.
- The payment review is read in full by screen readers, in order, with every value named: the focus lands on its
  heading, Send now's name carries the amount and the two ends of the address, preparing and sending are announced,
  and its warnings carry an icon as well as words. Send now still needs a click or a screen reader's activation:
  no key press sends a payment.
- On a window under 680 pixels high the balance header is compact, so Receive and Send fit without scrolling.
- Export CSV asks which rows (the whole account or what the filter shows) and which columns to write; notes are left
  out unless chosen, and the sheet says the file is plain text.
- The Browser link is listed on addons.mozilla.org, so Firefox installs it from there, signed by Mozilla and kept up
  to date. Its Firefox id is now held by that listing, and README.md, docs/BROWSER-LINK.md and SECURITY.md say so.
- `Tmds.DBus.Protocol`, which Avalonia already ships, is a direct reference for the Linux lock.

### Known limitation
- As in 1.0.7, a node's certificate is trusted at the first meeting, and `http://` nodes are not authenticated (the
  pickers now say which ones are).
- On Linux a locker that neither tells logind nor raises a screen saver signal is not seen, and Google Drive folders
  mirrored outside its own drive are not recognized as synced.

## 1.0.7

Still a beta and unaudited. This release checks the certificate of an `https://` node from the first time a wallet
meets it, adds Tor bridges for networks that block Tor, signs the release checksums with a PGP key, and fixes the
findings of a review made before the release.

### Fixed
- The program's own TLS connections (node checks, *Check certificate*, price rates, and the downloads of
  monero-wallet-rpc and Tor) no longer fetch a missing certificate of a chain, or revocation data, from an address
  the server's certificate names. That request went around Tor and the proxy and showed your IP address to whoever
  answered. Chains are now built only from what the server sends and what this computer holds.
- The same connections no longer resume an earlier TLS session, which let a node link checks made on different
  wallets' Tor circuits, or before and after a lock, to one program.
- A password change made with a wallet open no longer writes wallets.cache while Remember sync progress is off, and
  with the setting off a lock removes a cache left by an earlier version.
- A password still being checked when Windows locks or sleeps no longer opens the wallet afterwards.
- On Windows, a stop between the two renames of a vault save could leave no wallets.dat, and setting up a vault
  then shredded what was left. The next start, and a setup, now put the vault back.
- A save that carries a duress wipe overwrites the version it replaces even where the folder cannot be flushed.
- In the Browser link, a selection in a frame with no web address of its own was attributed to the page around it;
  it now names no site.
- Installing the same release of Tor again no longer deletes the copy in place, so a running Tor on Windows is left
  whole; Settings asks to stop Tor first.

### Added
- An `https://` node that is not pinned is no longer taken on trust. The first time a wallet meets one, Xrypt reads
  the node's certificate by the wallet's own route, runs the wallet pinned to it for that session, and offers in a
  closable notice to keep the pin, showing the fingerprint. *Switch to this node*, *Add to backups* and a failover
  read a node first in the same way. *Use without checking* skips pinning for a node on purpose; the choice is kept
  with the wallet and shown in Manage and on the backup rows. A change of a pinned certificate is handled as in
  1.0.6. This closes the known limitation of 1.0.6.
- Tor bridges, for networks that block Tor: obfs4, Snowflake and meek built in, and bridge lines you paste (obfs4,
  webtunnel, meek and Snowflake, or plain bridges). The transport program `lyrebird` and the bridge list come from
  the same Tor Project bundle and signature as `tor`, are hashed when installed and checked again before every
  start. Settings, Network & privacy, and the first-run Tor setup offer them.
- Releases carry `SHA256SUMS.asc`, a PGP signature of `SHA256SUMS` made with the Xrypt release key. Its fingerprint
  is in README.md, SECURITY.md, RELEASE.md and the release notes, and README.md says how to verify a download on
  Windows, Linux and macOS.

### Changed
- The vault keeps an `unchecked` field for every wallet, written in every slot. A vault from 1.0.6 opens unchanged,
  and its unpinned `https://` nodes ask for a pin once; 1.0.6 opens a vault from this release but drops the field at
  its next save.
- A secure wallet takes the pin, or the choice not to check, of its stored wallet's node, and reads the node first
  otherwise.
- Tor installed by this release also carries the bridge transport. A Tor installed earlier keeps working without
  bridges until Download & install is pressed again.
- The release workflow refuses to draft a release while no release key is published, and checks the signature
  after publishing.

### Known limitation
- A node's certificate is trusted at the first meeting, so someone who intercepts that first connection can still
  pose as the node; compare the fingerprint with one the operator gives. `http://` nodes are not authenticated. A
  wallet cannot start for the first time while its unpinned `https://` node is down.
- Bridges need the Tor that Xrypt installs for any transport. Downloading Tor itself still needs torproject.org, or
  your own proxy, or a tor you install by hand.

## 1.0.6

Still a beta and unaudited. This release lets the certificate of an `https://` node be pinned in Manage
wallet, Name & node, so that monero-wallet-rpc and the program's own checks accept that node only with that
certificate.

### Added
- The certificate of an `https://` node can be pinned in Manage wallet, Name & node. *Check certificate* shows what
  the node presents (its SHA-256 fingerprint, who it was issued to and by, and until when it is valid) without
  sending it a request, and *Pin this certificate* keeps the fingerprint with the wallet in the vault. A fingerprint
  pasted from the node's operator is compared with it first. monero-wallet-rpc then accepts that node only with that
  certificate, directly and through Tor or a proxy, and so do the program's own checks (Test, Add to backups, the
  sync line and the watch for a silent node). This closes the known limitation of 1.0.5.
- Pins go with their nodes: into the backup list, where a pinned node is marked *Pinned*, and back when a backup is
  picked. Pinning or unpinning the wallet's node, and any move to or from a pinned node, restarts the wallet's
  backend, without a rescan, because monero-wallet-rpc applies a pin only when it starts.
- When a pinned node shows another certificate, nothing syncs from it. The sync line says the certificate changed, a
  closable notice gives the new fingerprint, and after about a minute the wallet moves to its first backup node that
  answers. Manage offers to trust the new certificate or to remove the pin; nothing is pinned again by itself.
- Under an unpinned `https://` node, Manage says that its certificate is not pinned.

### Changed
- The vault keeps a `pins` field for every wallet, written in every slot whether it holds a pin or not. A vault
  from 1.0.5 opens unchanged, and 1.0.5 opens a vault from this release but ignores its pins and drops them at its
  next save.
- A secure wallet uses the pin of its stored wallet's node, for its session only.
- *Test* and *Add to backups* still refuse an unpinned node whose certificate is self-signed, and now say that
  pinning it lets them pass.

### Known limitation
- The certificate of an `https://` node that is not pinned is still not checked on the wallet's own connection, as
  SECURITY.md says under "Encryption to the node". Pinning it in Manage, an `.onion` node, or your own node avoids
  this.

## 1.0.5

Still a beta and unaudited. This release fixes issues confirmed in 1.0.4, recolors the Dreamland, Regal and Sinister themes, and shows a theme on its own for a moment after it
is saved.

### Fixed
- A coin cannot be frozen or unfrozen while a payment is being built, reviewed or sent; the Coins tab says why. A
  payment that turns out to spend a coin listed as frozen is refused before the review, and nothing is sent.
- Pressing Settings while the lock screen is still checking the password no longer opens the wallet behind Settings.
  The wallet stays locked, and the lock screen asks for the password again after Settings. Before, the Settings
  button could stay hidden and wallet switches were ignored until the next lock.
- Save in Settings waits while a password change, a restore or a test is running, and says so, instead of checking
  its password alongside it.
- Two password checks that overlap (the lock screen and the Settings gate) no longer leave a right password counted
  as a wrong one.
- A lock that falls during a password change no longer drops the sync progress kept for the other wallets of the
  profile.
- A copy made while a lock clears the clipboard stays on record, so the next lock or exit still clears it.

### Added
- Saving a different theme in Settings now shows it on its own for a moment: the logo on the pixel backdrop, as the
  lock screen draws it, fades in over the window, stays for about two seconds and fades out. It applies to every theme
  and does not take clicks. With reduced motion it appears and disappears without the fade.

### Changed
- The Dreamland theme takes its colors from lights on a white tree: the backdrop, the mark and the dots near the
  pointer now carry pink, violet, mint and blue. Panes, warnings and danger keep their colors.
- Regal and Sinister draw their gold as brushed 18kt gold instead of a flat yellow. Primary buttons, the selected
  tab, the mark, the backdrop strands and the dots have a bright band where the light catches them. In Regal the
  text of a primary button is now dark on the gold. Links, edges and the other gold of Regal keep the deep gold that
  reads on white.
- Tertiary text in Dreamland is a little lighter, so it keeps its contrast over the brighter backdrop.

### Known limitation
- The certificate of an `https://` node is still not checked on the wallet's own connection, as SECURITY.md says
  under "Encryption to the node", and pinning it is not offered yet. An `.onion` node, or your own, avoids this.

## 1.0.4

Still a beta and unaudited. This release fixes issues confirmed in 1.0.3 and adds three themes.

### Fixed
- A seed backup file is written only where no other ordinary account on the computer can read it. A file that
  another account owns, or whose permissions cannot be made yours alone, is refused with a message and keeps what it
  held. A file system that keeps no permissions at all, such as a USB drive formatted FAT or exFAT, is accepted as
  before. A network share or a mount that gives every file the same mode is refused.
- A duress wipe that could not be written at once (the vault held by antivirus or backup software, or a full disk)
  now holds for the rest of the run: every later password test, also after a lock, treats the wiped profile's
  password as wrong, and the wipe is written at the next save or as the program closes.
- A vault copy kept by Restore that another program held open during a duress wipe is removed once it is free, at
  the next unlock attempt or save, or as the program closes. A copy that a later restore keeps is left alone.
- A vault export can no longer be saved over the vault itself, a second name of it, or into the folder that holds
  it. An earlier backup at the chosen place is replaced only once the new copy is complete and on disk, and a file
  that already has the name the earlier backup waits under (the chosen name plus `.prev`) is never touched.
- On Linux and macOS, the version of the vault that a save replaces is overwritten only after the folder flush that
  makes the save durable has succeeded, so a failed flush cannot cost both versions.
- When the lock file in the data folder cannot be opened although the folder can be written, the program no longer
  runs without the lock, where a second copy could write the same vault. It says what to do and exits.
- A save dialog for a seed backup that is still open when the vault locks, the computer sleeps or the screen is left
  now writes nothing when it closes, and the backup no longer counts as saved. A history export whose wallet left the
  screen while its dialog was open writes nothing either.
- Locking now also clears an address or key the program copied when the wallet screen was not showing (Settings, Add
  wallet, or a copy for the browser), as it did when the wallet screen was open.
- The words typed into the backup check of Add wallet are cleared with the seed at a lock, as on the create screen.
- A SOCKS proxy in `settings.json` that is not an IP address and port (a hand edit, or a host name kept from an
  older version) is no longer used as written. Nothing is sent to a node on another computer until it is corrected in
  Settings and saved, as for a settings file that cannot be read. An IPv6 proxy with a zone id is refused in Settings.
- A price rate request whose connection broke while the answer was read is now counted as a failed request, so the
  next try waits as after any other failure.
- On macOS, `netstat` output in a layout the program does not read no longer counts as "nothing listens" when the
  program checks who took a port of the built-in Tor, so the open profile locks as it does when the owner is unknown.
- On Windows, a secure wallet folder that is a link to a network share, or to a mapped network drive, is refused like
  the share itself, when chosen and when the files are written.
- On Linux and macOS, a file the program rewrites is emptied only after it is confirmed not to be reached through a
  link, so a link put in its place at that moment cannot make the program empty another file.
- A temporary file name taken by a broken link no longer blocks every later save of the vault or the sync cache.
- A payment chosen with right-click, *Pay with Xrypt*, inside a frame that has no web address of its own (one written
  into the page, or blank) now names the page around it, so the Send tab shows the site and flags a plain http page.
- On Linux and macOS, a folder that connecting a browser or opening monero: links with Xrypt has to create, because
  the browser or the desktop has not made it yet, is created readable by you alone. Folders that already exist keep
  their permissions.
- The Browser link refuses links holding the blank characters the program refuses (fillers, the Braille blank,
  variation selectors), and leaves them out of the words it shows, as the program does. A selected address next to
  an emoji or a name in another script can still be paid.
- In the Browser link's light look, the status badges are a shade darker so their small text is easy to read, and
  with a Windows contrast theme every focused field and button shows where the focus is.
- The Browser link shows the problem flagged on its toolbar button when it opens, updates its status once a payment
  has started Xrypt, and shows a request's full words when you point at a shortened line.
- An all-users uninstall removes the monero: link handler only when it starts this copy of Xrypt, not when another
  program's command merely contains its path.
- The idle lock countdown now shows over the send review and the Manage sheet, at the top of the window there, so
  *Keep it unlocked* can be clicked while a sheet is open. A screen reader announces the countdown at its start and in its last seconds, not every second.
- A wallet screen that was left (for Settings, Add wallet or a secure wallet) is no longer kept in memory by its
  Receive tab until the vault locks, or by a warning closed on it until the program closes.
- In Settings, Appearance, the official address no longer runs under the buttons beside it in a narrow window. It
  moves to a line of its own and wraps there.
- The cards of Add wallet and of the secure wallet form show the focus ring when they have the keyboard focus, and a
  quiet, help, danger or link button keeps its focus ring while the pointer rests on it, in every theme.
- When the address sheet of a secure wallet or the question before automatic destroy closes, the keyboard focus goes
  back to where it was before it opened.
- Screen readers hear which word each field of the backup check asks for, and each Details button of the history is
  named after its row.
- A long address label, coin label or contact name no longer pushes its pills out of view or runs under the buttons of
  its row, and a long message wraps inside the toast.
- An open explanation of a help note closes when its screen is left, a paste that ends after its password field left
  the screen is dropped, and a file picked in Settings or on the first screen that is not on this computer is ignored
  instead of being read as a path.

### Added
- Three more themes in Settings, Appearance, each the same for every password like the others:
  - Dreamland, the dark theme on a twilight ground in purple and blue with white text. A little sunset pink and peach
    stays at the edges of the backdrop and in the mark, never on a pane.
  - Regal, the light theme in white and gold. Buttons and links are a deep antique gold that keeps text readable on
    white, and warnings are burnt orange so they stay apart from the gold.
  - Sinister, the dark theme on a black ground in gold, with warnings in orange and danger in red.
- In these three themes, checked radio buttons, check boxes and switches take the theme's own accent.

### Known limitation
- The certificate of an `https://` node is still not checked on the wallet's own connection, as SECURITY.md says
  under "Encryption to the node", and pinning it is not offered yet. An `.onion` node, or your own, avoids this.

## 1.0.3

Still a beta and unaudited. The review of 1.0.2 continued into 1.0.3. Its changes shipped here without a separate 1.0.2 release.

Before this release the code had a full internal security review. It covered the memory of the running program and
of its wallet backend, what a disk and the operating system keep, the vault and its duress design, the wrong-password
limit, the wallet backend, nodes and Tor, payments, the browser link, the supply chain and the release workflow. Each
finding was checked a second time before it was fixed, and each fix was checked by the same checker. The review is
not an independent audit.

### Memory and disk traces
What the review found to hold:
- After a lock, an idle lock or an exit, captures of the program's memory (a test vault, on Linux) held no copy of
  either vault password, the seeds, the private keys, the vault keys, the wallet files' passwords or the backend's
  login. While a profile is open, the vault password exists only in its field, never as a string.
- monero-wallet-rpc holds the open wallet's seed and keys while it runs, as SECURITY.md says, and it is gone after a
  lock, an idle lock, a secure wallet's close and an exit. On Linux with util-linux `setpriv` it is also gone within
  seconds when the program is killed.
- Requests that carry a seed, a key or a password are built in pinned buffers that are zeroed after use.
- After an exit, nothing taken from memory was left on disk.

What changed:
- On Linux and macOS the program sets its core-dump limit to zero as it starts, and monero-wallet-rpc and tor
  inherit it. If the program still ends on an error, it ends the backends first.
- The lock screen keeps no digest of a refused password, so a capture of its memory cannot test guesses faster than
  the key derivation allows. Typing the same wrong password again on the lock screen therefore counts again. Inside
  an open profile the digests are keyed for the session and forgotten at lock.
- A buffer that holds a secret is zeroed if the runtime ever collects one that was not disposed, and the unlock
  screen clears its copy of the password whatever happens.
- Show seed no longer asks monero-wallet-rpc for the seed again.
- A refused lock in RAM of the vault key's pool is written to the log, and on Windows the program asks for a larger
  working set and tries again.
- A duress unlock with wipe on duress no longer rewrites the sync cache at unlock, a trace a normal unlock never
  left. The real profile's part of the cache cannot be read once its slot is destroyed, and it is replaced at the
  next write of the cache.
- `attempts.json` is written so that each write overwrites the version it replaces. One that cannot be read is left
  as it is, and password checks wait until it reads again, instead of starting a new count with auto-destroy off.
- Leftover temporary copies of the vault and of the sync cache are overwritten before they are removed, also after a
  failed save, and on Linux and macOS the folder is flushed after a save's rename.
- Folders created above the data folder are readable by you only.
- Log lines written after a failure no longer say that a payment was being made, and a fatal error writes only the
  error's type.
- Copies to the clipboard carry the hint that keeps them out of clipboard history on Linux and macOS as well.
- SECURITY.md now lists what still stays: earlier encrypted copies of wallet files that monero-wallet-rpc's saves
  leave in a temporary folder on disk, the runtime's self-extraction folder, the .NET diagnostics port, crash reports
  on Windows, and the records the operating systems keep themselves.

### Security
- The seed and the wallet passwords are sent to monero-wallet-rpc only over connections made after the program has
  checked that the backend is its own. Before, the connection of the readiness check was reused, and on Linux another
  account that raced for the port could receive the seed while every check passed.
- Text goes to monero-wallet-rpc as UTF-8, so signed messages match other Monero wallets for every character. A seed
  passphrase stored by an earlier version keeps opening the same wallet. A new one with a character above U+FFFF
  (most emoji) is refused, because earlier versions sent such characters in a form that other wallets read
  differently, and a wallet that already has one shows a notice to move its funds to a new wallet.
- A seed wallet that opens to another main address than the one recorded for it stops with an error.
- A node address must name its port and no path, as monero-wallet-rpc reads it.
- The node address, the proxy and the node settings are passed to monero-wallet-rpc in its private configuration
  file, not on its command line.
- An own proxy is given as an IP address and port, and it is tested with SOCKS4a, which monero-wallet-rpc uses.
- A second copy of the program for the same account is refused across logon sessions, and an open wallet refuses to
  save over its slot when something else wrote it.
- macOS: the check of which process listens on a port reads the process id only from the fixed fields of netstat's
  output.
- The Tor port guards are released only right before tor starts, and a port whose owner cannot be read twice counts
  as taken.
- A new password with an unpaired surrogate character is refused, and a vault cannot be created with an empty decoy
  password.
- A program you bring is refused when others can write its folder through a POSIX access list or a shared group, or
  when it is on a network mount on Linux or macOS. A downloaded backend is location-checked before it first runs, a
  managed install whose `install.json` is missing is refused, and tor's version must be plain ASCII digits.
- Browser link: a payment request on a secure wallet is answered as when another screen covers the wallet, a waiting
  request is dropped when its profile locks, the socket on Linux and macOS stays open while every connection slot is
  busy, and the integrity check takes its reference hash first thing at start.
- Enhanced Security reports a part Windows refused at every start, and a refused wallet backend gets its own notice.

### Fixed
- Closing a notice above Send now holds the button again for a moment, so a second click there sends nothing.
- A payment whose record cannot be saved in the vault is not broadcast.
- The lookalike check knows the recipients recorded in the vault from the unlock on.
- Addresses and keys selected and copied on the wallet screen go through the guarded clipboard.
- A pasted payment link is shown quoted, with the sentence to confirm the address, as a request from outside is.
- More invisible characters and look-alike quotation marks are caught in requests, and paths in warnings mark
  hidden characters.
- The clipboard swap check also recognizes payment links that the payment parser refuses.
- A shown password's mouse selection is kept out of the X11 PRIMARY selection, and a shown password is masked when its
  Paste menu closes after the focus left it.
- A lock time that would round to zero (never lock) keeps its value.
- A fee above 0.01 XMR is pointed out whatever the amount.
- History: a time-locked incoming payment is no longer shown as spendable, a double spend seen is named, and a date
  past the year 9999 no longer empties the list.
- Verify payment and payment proofs call a payment confirmed only from 10 confirmations.
- The warning about a payment that may have left names the recorded recipients and amounts, and asks again while the
  wallet is still scanning.
- A payment stops when a coin listed as frozen is not frozen in the backend.
- A seed backup file that cannot be written is reported instead of ending the program.
- Removing a wallet says how many payment proofs and unchecked payments go with it.
- The restore-height warning cannot be skipped by pressing Set twice, and it counts the payments it hides.
- The create screen forgets the generated seed, its check and its backup when it is left, refuses a seed of the
  wrong length, calls out a 24- or 12-word seed as having no checksum word, clears itself at the idle lock time, and
  refuses a new seed passphrase that begins or ends with an invisible character.
- Secure wallet: folders on network mounts are refused outside Windows too, and the write checks again.
- Settings: a route change says that open wallets keep their route until a lock, a review of settings that could
  not be read starts from Tor when the file gave no route and keeps the old file as `settings.json.bad`, a node
  switch waits while the wallet starts, and a live switch checks again for a payment in flight after its save.
- On Linux and macOS the switch to lock when Windows locks shows off, with a caption that only the idle time applies.
- The price rates use the built-in Tor only once it is connected, and never start it.
- A node whose certificate the check refuses is no longer counted as silent.
- tor's progress and errors are read only from tor's own log lines.
- Every entry of the common-password list can match.

### Added
- A Monero theme in Settings, Appearance: the dark theme on a black ground, in Monero orange. The backdrop's dots,
  the accent, the glow and the mark turn orange, warnings turn yellow so they stay apart from it, and danger stays
  red. The dark theme is unchanged.

### Updated
- .NET 10.0.15 (from 10.0.12), with the fixes of the .NET security releases 10.0.13 to 10.0.15 (October and
  November 2026). A release carries its own .NET runtime, so these fixes reach Xrypt only through a new release. The
  SDK in `global.json` is 10.0.404, and the pins in `tools/runtime-packs.sha512` match the hashes nuget.org
  publishes.

### Build and release
- The release workflow makes a release only when CI passed on the commit (a macOS job that no runner took does not
  count), refuses a version whose tag is on another commit, checks again with write access that no release or draft
  of the tag exists, and checks the set of files before `SHA256SUMS` is made. The release notes list the Windows
  toolchain versions used.
- `build.sh`, `build.ps1`, `publish-linux.sh` and `publish-windows.ps1` were reworked. They name the .NET SDK that
  `global.json` needs when it is missing, and the publish scripts build what the release workflow builds. The
  publish scripts also check the runtime packs against their pins, put the documents beside the program, and check
  and put back the lock files that a publish restore changes. CI now runs both publish scripts.
- `tools/runtime-packs.sh` checks the packs of the version the SDK publishes with, so packs that an older SDK left
  in a shared NuGet cache no longer fail it. It also checks the SDK's own host stubs (`singlefilehost` and
  `apphost`) against the pinned packages.
- The CI integration job runs the official Monero CLI, checked by its signature, and fails when its settings are
  missing.
- A repository `NuGet.config` maps every package to nuget.org, and the release job's checkout keeps no token.
- The official address is in the program's version information (Comments), and the Windows manifest declares
  asInvoker and Windows 10 and 11.
- `publish-linux.sh` removes the stale symbol file.
- `Xrypt.sln` groups its projects into src, tests and tools.

### Documentation
- SECURITY.md, PUBLIC-API.md, README.md and the guides were corrected wherever the review found them claiming more
  or less than the program does. SECURITY.md opens its section on real funds with one rule that the other documents
  now repeat: use Xrypt on mainnet only with an amount you can afford to lose, after a full run on stagenet, until it
  has had an independent audit.
- SETUP-MONERO-RPC.md: the archives come from downloads.getmonero.org. Monero's GitHub releases link to them and
  list their hashes but do not host them. `hashes.txt` is checked as Monero's own guide does it, against
  binaryFate's key fingerprint, and the Settings sections are named as the program names them.
- STAGENET-TESTING.md: points to SETUP-MONERO-RPC.md for checking the archive, and names the Settings sections as the
  program does.
- THIRD-PARTY-NOTICES.md: the notices of the .NET 10.0.15 runtime. The texts of the runtime's notices and of the
  SkiaSharp and HarfBuzzSharp notices are now exactly as their packages ship them (some blank lines were missing).

## 1.0.1

A fix release, still a beta and unaudited.

### Fixed
- Emptying the lock, refresh or wrong-password count box in Settings showed a conversion error under the
  box. The box now keeps its setting while it is empty and shows the number again when it is left empty.
  A typed fraction becomes the nearest whole number.

### Updated
- Avalonia 12.2.1 (from 12.1.3).
- The pinned GitHub Actions that build and release Xrypt: upload-artifact 7.0.2, setup-dotnet 6.1.0 and
  download-artifact 8.0.2.
- The macOS package is built on GitHub's Intel macOS runner, because its Apple Silicon runners stopped taking
  this repository's jobs. It is still a native Apple Silicon build.

## 1.0.0

First release, a beta and unaudited. Test it on stagenet before it holds real funds.

### Vault and passwords
- An encrypted vault (`wallets.dat`) sealed with AES-256-GCM under a key derived with Argon2id (256 MiB,
  4 iterations, 4 lanes). A password is checked only by whether a slot's authentication tag verifies.
- Two slots of equal size in every vault. A second password (the duress password) opens a decoy
  profile with its own wallets and contacts, and nothing in the file or in either profile tells the two
  apart. Optional wipe-on-duress destroys the real profile when the duress password is used.
- Wrong passwords on the lock screen slow down (Standard, Strict or Off), and an optional auto-destroy
  removes the vault after 5 to 100 wrong passwords. Weakening either setting takes effect after 24 hours.
- Settings open from the lock screen only after a password of the vault, and choosing another
  monero-wallet-rpc or tor while a wallet is open takes that wallet's password.
- The vault key is kept encrypted in memory while a wallet is open, and password fields keep what is
  typed in memory that is zeroed at lock.
- Locks after an idle time and, on Windows, when the session locks or the computer sleeps.

### Wallets
- Several wallets behind one password: new, restored from a seed or from keys, or watch-only. Each
  runs its own monero-wallet-rpc and keeps syncing while it is open.
- An optional seed passphrase (Monero's seed offset) for a new wallet, and a secure wallet made from the
  seed and a passphrase that is never stored.
- Receive with a QR code and payment requests (`monero:` links), labeled subaddresses and accounts.
- Send to up to 15 recipients in one transaction, with the exact fee shown before anything is broadcast.
- History as a ledger with notes, CSV export, contacts, payment proofs, signed messages and reserve proofs.
- Coin control: freeze coins, or choose the coins a payment may spend.
- Up to four backup nodes per wallet, and an optional *Remember sync progress* file (`wallets.cache`) built like
  the vault.
- An optional price estimate in USD, CAD, EUR or GBP from CoinGecko, Coinpaprika or Kraken, asked through
  the wallet's route. Off by default.

### Network
- A built-in Tor client, installed only after Tor Project's signature and the download's checksum verify.
  It is the default for a new install, fails closed while it connects, and gives each open wallet
  circuits of its own.
- *Download & install* for monero-wallet-rpc, checked against binaryFate's pinned key and the signed
  SHA-256. A copy chosen by hand is held to the hash recorded when it was chosen.
- monero-wallet-rpc listens on `127.0.0.1` only, behind per-session credentials, and every call first
  checks that the port belongs to the process the program started.

### Protection against malware
- Clipboard watch for swapped addresses, and lookalike addresses called out in Send.
- Enhanced Security (Windows, off by default): the window is left out of screen capture, injected input
  is dropped, accessibility interfaces get no answer, other programs cannot open the process memory, and
  the program refuses to start on a hidden desktop.

### Browser link
- A Chrome and Firefox extension that passes `monero:` links and addresses from web pages to the program
  and asks for receive addresses. It holds no key, seed or balance and stores nothing. Every payment is
  confirmed in the program.

### Packaging
- Single-file, self-contained builds for Windows x64, Linux x64 and macOS (Apple Silicon), a per-user
  Windows setup program and MSI, and the Browser link for Chrome and Firefox, with `SHA256SUMS` and a
  build attestation. The binaries are unsigned.

### Known limits
- On macOS the port-ownership check reads the system netstat and ps. It is covered by unit tests on captured
  output and by CI on a Mac, and has had less real use than the Windows and Linux checks.
- See [SECURITY.md](SECURITY.md) for what the program does not protect against.
