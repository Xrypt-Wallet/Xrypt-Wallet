# Setting up monero-wallet-rpc

Xrypt drives the official `monero-wallet-rpc` binary and does not bundle it. That binary handles the keys, so
a tampered copy can steal every seed it is given. Do not trust a copy from anyone, this project included,
without verifying it. Checking the Monero maintainers' signature is the step that protects you, and it is
required before real funds are involved.

The recommended way, described below, is to download and verify the binary yourself. The program's Download &
install (on the startup screen, or in Settings, Wallet backend) performs the same checks for you. `hashes.txt`
must carry a good signature by binaryFate's key, which is pinned inside Xrypt by fingerprint, and the archive
must match its signed SHA-256. If either check fails, nothing is installed. That route trusts the copy of the key
inside the Xrypt release you run (see
[SECURITY.md, The monero-wallet-rpc installer](SECURITY.md#the-monero-wallet-rpc-installer)).

## 1. Download from an official source

Get the CLI archive for your operating system from one of these sources. They serve identical binaries, and
GitHub is preferable because it does not require trusting the website as well.

- GitHub: <https://github.com/monero-project/monero/releases>
- Website: <https://www.getmonero.org/downloads/>

The archive contains both `monerod` (the node) and `monero-wallet-rpc` (what Xrypt needs).

## 2. Verify the download

Monero publishes a signed `hashes.txt`. Check that the archive's hash is listed in it, and that the signature on
`hashes.txt` was made by the Monero maintainer key (its fingerprint is published at
<https://www.getmonero.org/downloads/#pgp> and in the `binaryFate` key).

Monero's own step-by-step guides:

- Windows, for beginners: <https://www.getmonero.org/resources/user-guides/verification-windows-beginner.html>
- Command line, all platforms: <https://www.getmonero.org/resources/user-guides/verification-allos-advanced.html>

The short version, once the maintainer key is imported and `hashes.txt` and its `.sig` are downloaded:

```bash
gpg --verify hashes.txt.sig hashes.txt      # must report "Good signature" from the Monero key
# then confirm that the archive's hash is listed:
#   Windows PowerShell:  Get-FileHash .\monero-win-x64-*.zip -Algorithm SHA256
#   Linux and macOS:     shasum -a 256 monero-*.tar.bz2
```

Continue only if the signature is good and the archive's hash appears in `hashes.txt`.

## 3. Extract it and point Xrypt at it

Extract the archive to a stable location outside any cloud-synced folder, since a sync client interferes with the
node's data files. In Xrypt, open Settings, Wallet backend, paste the full path to `monero-wallet-rpc` (or
`monero-wallet-rpc.exe`), or leave the field blank if the binary is on your PATH. Press Test, which should report the
version, then Save changes.

Choose a folder that only you can change, one under your user profile (on Windows, `%LOCALAPPDATA%\monero` for
example) and not one created directly under `C:\`, which every account on the computer can write to. Xrypt refuses a
program in a folder that other accounts can change, and records the file's SHA-256 when its path is saved. After you
replace the file yourself (an update, for example), enter its full path in Settings again and save with your
password.

## 4. Run a node for your network

Xrypt starts its own short-lived `monero-wallet-rpc`, so only the node needs to run:

```bash
# stagenet (like mainnet, without value; start here)
monerod --stagenet
# testnet (fast, without value)
monerod --testnet
# mainnet (real funds; only after testing on the networks above)
monerod
```

The default node addresses, filled in by the network picker (new wallets default to stagenet), are
`http://127.0.0.1:18081` for mainnet, `http://127.0.0.1:38081` for stagenet and `http://127.0.0.1:28081` for testnet.

Use Settings, Network & privacy, Test to confirm that the node responds before creating a wallet, and let the node
finish syncing (`SYNCHRONIZED OK`) so that balances and sends work.

## 5. Moving to mainnet

The create screen shows a red warning whenever mainnet is selected. Take it seriously. The program is unaudited,
transactions cannot be reversed, and the wipe-on-duress option permanently destroys the real seed on the device.
Before using mainnet:

- Complete the full flow on stagenet at least once (receive, send, restart, restore).
- Keep an independent written backup of every seed generated.
- Start with a small amount you can afford to lose.
- Have the program professionally audited before it holds meaningful funds (see [SECURITY.md](SECURITY.md)).

Remote nodes are convenient but reveal your IP address and the origin of your transactions to the node operator.
For privacy on mainnet, run your own node, optionally over Tor (see [SECURITY.md](SECURITY.md#choosing-a-node)).
