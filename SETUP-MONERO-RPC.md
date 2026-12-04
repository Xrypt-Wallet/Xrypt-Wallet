# Setting up monero-wallet-rpc

Xrypt drives the official `monero-wallet-rpc` program and does not bundle it. That program handles the keys, so a
tampered copy can steal every seed it is given. Do not trust a copy from anyone, this project included, without
verifying it. Checking the Monero maintainers' signature is the step that protects you, and it is required before
real funds are involved.

There are two ways to get it:

- **Let Xrypt install it.** Download & install, on the startup screen or in Settings, Backend, fetches the official
  archive from getmonero.org and installs it only if `hashes.txt` carries a good signature by binaryFate's key, which
  Xrypt pins by fingerprint, and the archive matches its signed SHA-256. If either check fails, nothing is installed.
  This route trusts the copy of the key inside the Xrypt release you run (see
  [SECURITY.md, The monero-wallet-rpc installer](SECURITY.md#the-monero-wallet-rpc-installer)).
- **Download and verify it yourself**, as described below. This is the recommended way, because it does not depend on
  Xrypt at all.

## 1. Download the official archive

The archives are served from `downloads.getmonero.org`. Get the CLI archive for your operating system from
<https://www.getmonero.org/downloads/> (the "CLI" downloads, not the GUI wallet). Each release on
<https://github.com/monero-project/monero/releases> links to the same files and lists their SHA-256 hashes, which gives
a second, independent place to compare a hash with. GitHub does not host the archives themselves.

The archive contains both `monerod` (the node) and `monero-wallet-rpc` (what Xrypt needs).

## 2. Verify the download

Monero publishes `hashes.txt` at <https://www.getmonero.org/downloads/hashes.txt>, a list of SHA-256 hashes signed by
binaryFate, the maintainer who signs the releases. The key is `utils/gpg_keys/binaryfate.asc` in the Monero repository,
and its fingerprint is:

```text
81AC 591F E9C4 B65C 5806  AFC3 F0AF 4D46 2A0B DF92
```

This is also the fingerprint that Xrypt's own installer accepts.

Monero's step-by-step guides:

- Windows, for beginners: <https://www.getmonero.org/resources/user-guides/verification-windows-beginner.html>
- Command line, all platforms: <https://www.getmonero.org/resources/user-guides/verification-allos-advanced.html>

The short version, with the key from
<https://raw.githubusercontent.com/monero-project/monero/master/utils/gpg_keys/binaryfate.asc>:

```bash
gpg --keyid-format long --with-fingerprint binaryfate.asc   # check first: must show the fingerprint above, or stop
gpg --import binaryfate.asc                                 # only after the fingerprint matched
gpg --verify hashes.txt                                     # must report "Good signature" from binaryFate, and its
                                                            # "using RSA key" or "Primary key fingerprint" line must
                                                            # be 81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92
# then confirm that the archive's hash is the one listed in hashes.txt:
#   Windows PowerShell:  Get-FileHash .\monero-win-x64-v*.zip -Algorithm SHA256
#   Linux and macOS:     shasum -a 256 monero-*-v*.tar.bz2
```

Continue only if the fingerprint matches before the import, the signature is good and was made by that key (a
"Good signature" from another key with the same name means stop), and the archive's hash appears in `hashes.txt`.

## 3. Extract it and point Xrypt at it

Extract the archive to a stable location outside any cloud-synced folder, since a sync client interferes with the
node's data files. Choose a folder that only you can change, under your user profile (on Windows,
`%LOCALAPPDATA%\monero` for example), and not a folder created directly under `C:\`, which every account on the
computer can write to. Xrypt refuses a program in a folder that other accounts can change.

In Xrypt, open Settings, Backend, and paste the full path to `monero-wallet-rpc` (`monero-wallet-rpc.exe` on Windows)
into Wallet backend, or leave the field empty when the program is on your PATH. Press Test, which reports the version,
then Save changes. A copy you bring is not held to a minimum version, but the in-program Download & install refuses
a release older than 0.18.5.1 (`WalletRpcInstaller.MinimumVersion`), so use at least that one. Xrypt records the
file's SHA-256 when its path is saved, and from then on it starts only that exact
file. After you replace the file yourself (an update, for example), enter its full path in Settings again and save with
your password.

## 4. Run a node for your network

Xrypt starts its own short-lived `monero-wallet-rpc` at each unlock, so only the node needs to run:

```bash
# stagenet (like mainnet, without value; start here)
monerod --stagenet
# testnet (fast, without value)
monerod --testnet
# mainnet (real funds; only after testing on the networks above)
monerod
```

New wallets default to stagenet. The network picker fills in the local node's address for each network:
`http://127.0.0.1:18081` for mainnet, `http://127.0.0.1:38081` for stagenet and `http://127.0.0.1:28081` for testnet.

Before creating a wallet, press Test in Settings, Network & privacy to confirm that the node answers, and let the node
finish syncing (`SYNCHRONIZED OK` in its output) so that balances and sends work.

## 5. Moving to mainnet

The create screen shows a red warning whenever Mainnet is selected. Take it seriously. The program is unaudited,
transactions cannot be reversed, and the wipe-on-duress option permanently destroys the real seed on the device.
Before using mainnet:

- Complete the whole flow on stagenet at least once (receive, send, restart, restore).
- Keep an independent written backup of every seed generated.
- Xrypt is an unaudited beta: use it on mainnet only with an amount you can afford to lose, after a full run on
  stagenet, until it has had an independent audit (see [SECURITY.md](SECURITY.md#before-you-trust-it-with-real-funds)).

A remote node is convenient, but its operator sees your IP address and when your transactions are sent. For privacy
on mainnet, run your own node, or reach nodes over Tor (see [SECURITY.md](SECURITY.md#choosing-a-node)).
