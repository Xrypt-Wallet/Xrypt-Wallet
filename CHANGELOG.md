# Changelog

Each release has a section headed by its version. The release workflow copies that section into the
release notes.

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
