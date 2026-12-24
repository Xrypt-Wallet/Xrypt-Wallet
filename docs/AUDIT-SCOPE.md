# Audit scope

**Xrypt has not had an independent audit.** This is what an auditor would be given: what is Xrypt's own code, what is
not, what the program claims to protect, where it says it stops, how to build it, and where to start. It adds no claim
to [SECURITY.md](../SECURITY.md), which is the statement to test. Name the release tag and commit under review in the
engagement, since paths and line counts below move.

## The program

Xrypt is a desktop Monero wallet for Windows, Linux and macOS (.NET 10, Avalonia). It does not build or sign
transactions itself: each open wallet is a `monero-wallet-rpc` process it starts and drives over `127.0.0.1`. Its own
work is keeping the seeds, deciding what the backend is told and where it connects, and showing what is paid before it
is paid.

## In scope: Xrypt's own code

Sizes are rough line counts of source, tests not included.

| Area | Where | Lines | Described in SECURITY.md |
|---|---|---|---|
| Vault format, password handling, two slots, sync cache, backups | `src/Xrypt.Engine/Vault`, [PUBLIC-API.md](../PUBLIC-API.md) | 6,800 | The vault, Remember sync progress |
| Argon2id and BLAKE2b, which make every vault, backup and kept-file key; part of Xrypt, adapted from the Konscious package | `Argon2Kdf.cs` and `Blake2b.cs` in `src/Xrypt.Engine/Vault` | in the above, 700 | The vault, Memory |
| Duress password, wipe-on-duress, wrong-password slowdown and auto-destroy | `src/Xrypt.Engine/Vault`, the unlock and Settings screens in `src/Xrypt.App` | in the above | Duress password and deniability, Wrong passwords |
| Secrets in memory, crash dumps, process hardening | `src/Xrypt.Engine/Memory`, `src/Xrypt.App/Controls` | 1,700 | Memory |
| RPC transport: starting the backend, its credentials and session certificate, port ownership, node trust and pins | `src/Xrypt.Engine/Rpc` | 7,700 | The wallet backend, Nodes |
| Offline signing: the files between the two computers, the review of a payment before it is signed | `OfflineSigning.cs` and `OfflineFile.cs` in `src/Xrypt.Engine/Rpc` | in the above | Offline signing |
| Tor and proxy routing, bridges | `src/Xrypt.Engine/Tor`, `src/Xrypt.Engine/Rpc` | 1,000 | Network and Tor |
| Downloads: the OpenPGP verifier written for Xrypt, the monero-wallet-rpc and Tor installers, unpacking | `src/Xrypt.Engine/Provisioning` | 4,700 | Downloads and releases, The programs a seed is handed to |
| Program installers and packages | `installer/`, `tools/`, `publish-linux.sh`, `publish-windows.ps1` | 230 and scripts | Files on disk |
| Browser link: native messaging host, local channel, parent check, requests and consent, the extension | `src/Xrypt.Engine/Browser`, `src/Xrypt.App/Browser`, `extension/src` | 3,400 and 1,100 | Browser link |
| Files: permissions, replacing and overwriting, synced-folder detection | `src/Xrypt.Engine/Files` | 2,500 | Files on disk |
| Addresses, amounts, payment links and review text; the address checksum (Base58 and Keccak-256 are implemented here) | `src/Xrypt.Engine/Money` | 2,000 | Swapped and lookalike addresses |
| The program's screens: send confirmation, locking, clipboard, Enhanced Security (Windows, Linux) | `src/Xrypt.App` | 40,500 | Locking, Enhanced Security |
| Price rates and update check | `src/Xrypt.Engine/Pricing`, `src/Xrypt.Engine/Updates` | 900 | Price rates, Check for updates |
| Build and release chain | `.github/workflows/`, `tools/`, `release-key/`, [RELEASE.md](../RELEASE.md) | scripts | Where a release comes from |

## Not Xrypt's code

Report a finding in these to their authors. How Xrypt calls, configures, downloads and verifies them is in scope.

- **Monero** (`monero-wallet-rpc`, `monerod`): wallet cryptography, transaction construction, ring selection, seed and
  subaddress derivation, the wallet file format, the node protocol.
- **Tor** and **lyrebird**, from Tor Project.
- **.NET 10** runtime and base library, including AES-GCM, HKDF, SHA-2, RSA and TLS through the operating system's
  libraries.
- **Avalonia** (user interface), **CommunityToolkit.Mvvm**, **QRCoder**, **SharpZipLib** (unpacking downloads that were
  verified first) and **Tmds.DBus.Protocol**. Exact versions are in the `packages.lock.json` files.

## Threat model

What an auditor should try to do, with the claim each attempt tests:

| Attacker | Tries to | Claim |
|---|---|---|
| Holds a copy of `wallets.dat` (and `wallets.cache`) | Read it, tell how many profiles exist | Only guessing at Argon2id's cost; no one can tell a decoy from random filler |
| Holds the duress password and the computer | Show that another profile exists, or reach it | The decoy looks like a single-profile vault; SECURITY.md lists what still tells them apart |
| Another account on the computer | Drive the open wallet, take its port, swap a program that is handed the seed | Loopback, session credentials and certificate, port ownership, file locations checked |
| A web page or a browser extension | Make a payment, read the wallet, learn its state | Payments are confirmed in the program; replies carry almost nothing |
| Network path, Tor exit, hostile node | Read or change traffic, impersonate a node, make the wallet miss a payment or overpay | Pinned or read-first certificates, Tor fails closed, limits on what a node's answer is trusted for |
| Mirror or network during a download | Get a program of theirs installed and handed the seed | Only files matching a checksum list signed by the pinned publisher keys are installed |
| Controls the watch-only computer of offline signing, and so holds the view key | Get another payment signed than the one shown, or change sent where the seed does not find it | The signing computer shows what the payment itself says and signs change only to accounts its vault saved |
| Someone at the unlocked keyboard or the lock screen | Change where the seed goes, weaken the wrong-password protection, send money | Password for the programs and for turning protection down, which also waits 24 hours |

**Outside the model**, by the documents' own statement: a program running as you or as an administrator, a compromised
operating system, hardware attacks, and what the blockchain or a node learns by design.

## Known limits

Read these first, so that a report starts where the documents stop. Each is in SECURITY.md:

- Copies of the vault taken at different times show which slot changed; timing and file-system traces can separate a
  wiping duress unlock from a normal one (Duress, Limits).
- A wipe flag can be read by decrypting the decoy offline before the program has opened it.
- Secrets of the open profile are ordinary strings while it is unlocked (Memory).
- On Linux and macOS a capture of the whole process can rebuild the sealed vault key.
- Overwriting cannot reach copies kept by SSDs, copy-on-write file systems or snapshots (Secure deletion).
- On Linux and macOS the Browser link's browser check compares only a file name.
- Downloads make no certificate revocation check; installs rely on signatures.
- The release binaries and installers are not code-signed; the checksum list is signed.
- The maintainer is one person, so releases have a self-review, not a second reviewer
  ([RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md)).

## Build and test

The SDK version is the one in `global.json`, and packages are restored in locked mode.

```bash
./build.sh                                              # locked restore, build (warnings are errors), unit tests
node --test extension/test/*.test.mjs                   # Browser link
node extension/build.mjs --zip out --name browser       # extension packages
dotnet run -c Release --project tools/ScreenChecks -- ui-snapshots   # every screen, headless (long)
```

The integration tests (real `monero-wallet-rpc` on a private regtest chain) and the end-to-end tests are set up as
[STAGENET-TESTING.md](../STAGENET-TESTING.md) describes. Never run a test build against a data folder that holds a real
vault. `tools/repro-build.sh` makes the released archives and `tools/build-installers.ps1` the Windows installers. Both can be
run again and compared with a release; what that comparison has and has not shown is in
[RELEASE.md](../RELEASE.md#reproducible-archives-and-installers).

## Suggested order

By what a mistake would cost and how much of it is Xrypt's own:

1. Vault format, key derivation and saving: a mistake loses the funds or gives them away, and two-slot sealing is
   Xrypt's own design.
2. Duress, wipe and auto-destroy: irreversible, and the deniability claim is the hardest to hold.
3. Backend start and RPC transport: where the seed leaves the program.
4. Download verification and the installers: what gets to be handed the seed. The OpenPGP parser and verifier are
   written here.
5. Node trust, certificate pins and Tor routing.
6. Send confirmation, amounts, addresses and payment links.
7. Browser link.
8. Memory handling and Enhanced Security.
9. Build and release chain.

## Reporting

Privately, as SECURITY.md, Reporting a vulnerability, says. A report is most useful with the commit, the steps and the
claim it breaks.
