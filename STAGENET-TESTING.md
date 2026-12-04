# Testing Xrypt

Stagenet is Monero's test network. Its coins have no value, so it is the right place to exercise a wallet end to
end without risk. Do not test with mainnet funds.

This document covers a manual run on stagenet, the automated integration tests on a private regtest chain, and the
end-to-end tests that drive the whole program through its interface.

## Manual testing on stagenet

### 1. Get the Monero tools

Download the official Monero CLI archive, verify it as [SETUP-MONERO-RPC.md](SETUP-MONERO-RPC.md) describes, and note
the path to `monero-wallet-rpc` (`monero-wallet-rpc.exe` on Windows), or let the program's Download & install fetch and
verify it. Nothing needs to be built, since Xrypt drives this program directly. A local stagenet node also needs
`monerod` from the same archive.

### 2. Run a stagenet node

```bash
monerod --stagenet
# wait for it to sync; it serves RPC on 127.0.0.1:38081 by default
```

A remote stagenet node works as well, but a local one is the simplest and the most private.

### 3. Configure Xrypt

Start the program, open Settings, and:

1. In Backend, set the monero-wallet-rpc path (or leave it empty when the program is on your PATH) and press Test.
   The version should appear.
2. In Network & privacy, choose Stagenet with `http://127.0.0.1:38081` (or a stagenet preset) and press Test. The
   node's current height should appear.
3. Press Save changes.

### 4. Create a wallet

1. On the create screen, keep Create a new wallet selected and click Create my seed.
2. Write the 25 words down, then either pass the three-word check or save the backup file. The file is plain text by
   design, so treat it like cash.
3. Set a strong main password, and optionally a duress password with a decoy seed.
4. Press Create the vault, then unlock with your password.

### 5. Exercise it

- **Receive.** Copy the address from the Receive tab, get stagenet coins from a faucet (search for "monero stagenet
  faucet") and send them to it.
- **Sync.** Watch the balance appear as the wallet syncs (the status shows the height).
- **Send.** Send some back to the faucet or to another stagenet address. Confirm that the transaction hash and fee
  are reported and that the balance updates.
- **History.** Confirm that incoming and outgoing transfers appear in the History tab.
- **Restart.** Lock, close the program, start it again and unlock. The wallet should restore from its seed and sync
  again. Between runs, no wallet data but the encrypted vault should be on disk, so there should be no `xrypt_*`
  folder in the temporary directory. `settings.json`, `attempts.json` and the logs persist and hold no secrets.
- **Remember sync progress.** Turn it on (Settings, Security), let the wallet sync, then lock and unlock. The wallet
  should continue where its scan stopped instead of starting from its restore height. `wallets.cache` (128 MiB) is now
  beside the vault, and turning the setting off removes it.
- **Duress, if set.** Unlock with the duress password and confirm that the decoy opens. To check wipe-on-duress,
  use a throwaway vault and confirm that the real slot is destroyed. The wipe cannot be undone, so test it only on a
  disposable vault.
- **Wrong passwords.** On a throwaway vault, type wrong passwords on the lock screen and confirm that the password
  box is grayed out during the wait and that the screen says only "Wrong password.".
- **Several wallets.** Add a second wallet (the **+** next to the wallet's name), switch between them, lock and
  unlock (the vault reopens on the wallet used last), and check that the duress password's profile shows none of
  them.
- **Contacts and payment requests.** Save a contact and pay it. Request an amount on Receive and pay it by pasting the
  copied `monero:` link into another wallet's Send. Pay two recipients at once.
- **Tools.** Prove a payment from History (*Prove this payment*), sign and check a message, and make and check a
  reserve proof.
- **Built-in Tor.** In Settings, Network & privacy, choose Built-in Tor, press Download & install in the Tor panel, save, and
  watch the status reach Tor connected. Lock and unlock, and the wallet's badge reads TOR while it syncs. Press
  Stop for Tor, and the badge turns to TOR · RECONNECTING and the node height stops updating, since nothing goes
  direct. Press Start or restart and it carries on.
- **Coin control.** Receive two payments, freeze one on the Coins tab, and try to send more than the other. The send
  is refused, and Send max sends only the unfrozen coin. Lock and unlock, and the coin is still frozen. Unfreeze it
  and it can be spent again.

## Integration tests on regtest

The `Xrypt.Chain.Tests` project drives the real `monero-wallet-rpc`. The quickest setup is a private regtest chain
(no download, no network, blocks mined on demand), which is what CI runs on every push.

```bash
monerod --regtest --offline --fixed-difficulty 1 --data-dir /tmp/xrt-regtest \
        --rpc-bind-ip 127.0.0.1 --rpc-bind-port 18081 --non-interactive --detach

export XRYPT_WALLET_RPC=/path/to/monero-wallet-rpc
export XRYPT_DAEMON=http://127.0.0.1:18081
export XRYPT_NETWORK=regtest
dotnet test tests/Xrypt.Chain.Tests -c Release
```

On regtest the suite mines coins to a fresh wallet and runs a full money flow: it prepares a send, checks the exact
fee, relays it, proves it with the transaction key, checks the history and sweeps everything back. It also covers
coin control (two coins, one frozen, where a send that would need the frozen one is refused, Send max leaves it out,
and after a lock the vault's list freezes it again) and the security checks. The backend refuses unauthenticated and
cross-origin requests, keeps its files inside the shredded session folder, and never has its password on the command
line. An impostor that takes the backend's port first never receives the seed, whether it answers at once or waits
for the real backend to die before answering.

To run against stagenet instead, point `XRYPT_DAEMON` at a synced stagenet node and set `XRYPT_NETWORK=stagenet`. The
money-flow tests are then skipped, because they need to mine. Without the variables, every test is skipped with a
notice, so a green run with nothing configured means skipped, not passed. On a CI runner (`CI=true`) a missing
variable fails the run instead, so the integration job cannot turn green with nothing run. The CI job uses the
official Linux CLI, checked against binaryFate's signed `hashes.txt`, and fails if it is older than the minimum the
program accepts. The location tests that need root run under `sudo` on the Linux CI leg.

## End-to-end tests

One scenario (`tests/Ui.Shared/WalletScenario.cs`) uses the program the way a person does. It creates a vault, writes
down and checks the seed, sets a duress password with a decoy, unlocks both wallets, receives mined coins, copies the
address, sends 12.5 XMR to the decoy with the confirmation checked line by line, finds the payment in History, sees
the decoy receive it, freezes a coin on the Coins tab and opens Settings. It then adds a second wallet (a new seed,
backup checked), switches back, saves the decoy as a contact, pays the contact and the second wallet in one
transaction, sees the second wallet receive its share, locks, checks that the vault reopens on the wallet used last
with the contact still there and the coin still frozen, and checks that the duress password still opens only the
decoy (paid twice, with no contacts). Mining is the only step done outside the interface. The scenario needs the
regtest node above and `monero-wallet-rpc`, and it leaves a screenshot of every step. Two drivers run it.

**Linux, in process**, which CI runs on every push. It uses real pointer and keyboard input and a fresh profile in a
temporary home folder, never yours.

```bash
XRYPT_UI_DAEMON=http://127.0.0.1:18081 \
  dotnet run -c Release --project tests/Xrypt.Ui.Headless -- e2e-screens
```

**Windows, the real `Xrypt.exe`**, driven from outside through UI Automation. `.github/workflows/e2e-windows.yml` runs
it on every push and before every release, against the exact release zip. It refuses to run if `%APPDATA%\Xrypt`
already exists, so it cannot touch a real vault. Run it on a fresh virtual machine.

```powershell
# monerod --regtest running as above. With no monero-wallet-rpc.exe next to Xrypt.exe, the
# scenario starts by installing it with the program's own Download & install (from getmonero.org).
$env:XRYPT_UI_DAEMON = "http://127.0.0.1:18081"
dotnet run -c Release --project tests/Xrypt.Ui.Windows -- C:\path\to\Xrypt.exe e2e-screens
```

After the scenario it closes the program with its close button and fails if `monero-wallet-rpc` is still running, a
session folder is left in `%TEMP%`, or anything was written next to the exe. The screenshots are the run's
`e2e-screens-windows` artifact. Run the workflow by hand with *publish_screenshots*, or put `[e2e-screenshots]` in a
pushed commit message, to get them on the `ci/e2e-screenshots` branch as well.

## Before mainnet

Even after stagenet passes cleanly, the program is unaudited. Xrypt is an unaudited beta: use it on mainnet only with
an amount you can afford to lose, after a full run on stagenet, until it has had an independent audit (see
[SECURITY.md](SECURITY.md#before-you-trust-it-with-real-funds)).
