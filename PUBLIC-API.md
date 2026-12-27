# Xrypt.Engine public API

`Xrypt.Engine` is a .NET 10 class library with no UI dependencies. Another application can reference it to get the
vault format, the duress logic and the monero-wallet-rpc orchestration without the Avalonia desktop program. This
page describes the main public types by namespace, with what each one guarantees. The XML comments in the source
document every public type, the ones left out here included.

The library is unaudited, like the program. Do not build anything that holds real funds on it before it has had a
professional security review (see [SECURITY.md](SECURITY.md)).

## Contents

- [Xrypt.Engine.Vault](#xryptenginevault)
- [Xrypt.Engine.Memory](#xryptenginememory)
- [Xrypt.Engine.Files](#xryptenginefiles)
- [Xrypt.Engine.Money](#xryptenginemoney)
- [Xrypt.Engine.Rpc](#xryptenginerpc)
- [Xrypt.Engine.Provisioning](#xryptengineprovisioning)
- [Xrypt.Engine.Tor](#xryptenginetor)
- [Xrypt.Engine.Pricing](#xryptenginepricing)
- [Xrypt.Engine.Browser](#xryptenginebrowser)
- [Xrypt.Engine.Logging](#xryptenginelogging)
- [Lifetime and threading](#lifetime-and-threading)

## Xrypt.Engine.Vault

### VaultStore

Creates, loads and unlocks the two-slot vault file. Each slot holds one profile (`WalletProfile`, wallets and
contacts). Every operation is symmetric. Nothing distinguishes the decoy from the real profile, and no method reports
which slot opened.

- `Create(path, mainPassword, mainSecrets, duressPassword?, duressSecrets?, argon?)` creates a vault with one wallet
  per profile, and `Create(path, mainPassword, mainProfile, duressPassword?, duressProfile?, argon?)` one with whole
  profiles. Both throw `ArgumentException` for an empty main or duress password, a duress password equal to the main
  one, the same wallet (mnemonic or address) in both profiles, a half-specified duress profile, and
  `WipeOtherSlotOnUnlock` on the main profile.
- `Load(path)` and `Exists(path)`. `Load` throws `IOException` for a vault file that is a link, since a write would
  replace the link; a linked folder works. `DiscardTemporary(vaultPath)` overwrites and deletes `<vault>.tmp`, which a
  write cut short can leave holding a whole vault; every write of the vault does this before it writes that name.
  `RecoverInterruptedSwap(vaultPath)` puts back a vault that a swap cut short left without its name: when no file has
  the vault's name, the displaced version waits as `<vault>.prev` or `<vault>.replaced-*`, and `<vault>.tmp` reads as
  a vault, the temporary file is moved into place (on Windows a stop between the two renames of `File.Replace` leaves
  that state). Beside a whole vault it overwrites and deletes a `<vault>.prev` that a stop after the swap left. Call
  it before deciding that no vault exists; `Create` does. It never throws. `RecoverBeforeRestore(vaultPath)` does the same
  before a restore writes `<vault>.tmp`, and puts back a whole vault that waits there alone too, as `Create` does. It throws
  `IOException` when such a file cannot be read or moved, and must not be overwritten then.
- `Unlock(password)` returns an `UnlockResult(Profile)` for whichever slot the password opens, or null. `Secrets` is
  the profile's active wallet. A password matches only by authenticating a slot's AES-GCM tag, and no plaintext
  comparison exists. The opened slot's policy (wipe-on-duress) runs before the method returns. Every successful unlock
  also re-seals the opened slot (fresh nonce, key already derived) and rewrites the file, so a duress unlock, which
  must write to wipe, and a normal one leave the same trace. The write is silent and best-effort. Neither kind of
  unlock writes the sync cache: after a wipe, the wiped profile's part of it stays, unreadable, until a session opened
  by that unlock (`OpenSession`) next writes the cache. A slot whose payload has no version or an unknown one is
  refused with `InvalidDataException`.
- `OpenSession(password)` returns an `OpenVault` for whichever slot opens (with the same policy as `Unlock`), or null.
  Changes are saved through it.
- `ChangePassword(current, new, limiter)` re-seals whichever slot `current` opens under `new`. When it fails after `current`
  was found right, the files are left as an unlock with it leaves them, a wipe included.
  Supply the same persistent limiter used for unlock. The result is a `PasswordCheck`. Handle `DestroyDue` as
  at unlock. An empty new password or one that opens the other slot raises `ArgumentException`. The test of
  `current` runs inside `limiter.Check`, so this call cannot be used as an uncounted password test. A vault whose
  Argon2 settings need more than 1 GiB of passes per key raises `InvalidOperationException` before any derivation
  and before the count, since a change derives up to eight keys and is held to the same 8 GiB total as an unlock.
- `CheckPassword(password)` is true when the password opens either slot (both are tried, as for an unlock). It only
  checks. No policy runs and nothing is written, so it never fires wipe-on-duress. Use it to confirm a change while no
  profile is open, and `OpenVault.CheckPassword` while one is.
- `CanRecover(path)` is true when the vault at `path` is damaged or missing and the recovery copy beside it
  (`<vault>.replaced-recovery`, a copy of the last save) reads as a vault and is not a link. `IsMissingWithRecovery(path)`
  is true when no vault is there and such a copy is, and `KeepRecoveryOfMissingVault(path)` gives that copy a dated name
  before a new vault takes the place (creating one calls it). `RecoverSession(path, password,
  limiter)` restores that copy and opens it, with the test of `password` inside `limiter.Check`; it returns the
  `PasswordCheck` and, when the password is right, the `OpenVault`. Call it only after the user chose to restore.
- `UnusedReplacedPath(vaultPath)` and `UnusedReplacedPath(vaultPath, now)` return a name no file has yet for keeping
  the vault a restore replaces: `<vault>.replaced-yyyyMMdd-HHmmss`, with `-2`, `-3` and so on added while the name is
  taken (`IOException` past `-999`). `File.Replace` overwrites an existing backup name, so never pass it one that a
  copy already has.
- `KeptCopies(vaultPath)` lists the files with such a dated name beside the vault, by name, without the recovery
  copy. `DeleteKeptCopies(vaultPath)` overwrites and deletes them (one with another name elsewhere is only unlinked,
  since that name is a backup of the user's) and touches neither the vault nor its recovery copy. It deletes nothing
  and throws when the vault cannot be read (`IOException`) or is damaged (`InvalidDataException`), and throws
  `IOException` when a copy is still there because another program holds it. Call it only when the user asked for it.
- `ReadForBackup(vaultPath)` returns the bytes to export as a backup: the file as it is, with a duress wipe that could not
  be written yet applied to the copy. It writes nothing, and throws `InvalidDataException` for a damaged vault. Before a
  restore replaces a vault that it keeps, call `FinishPendingDuressWorkBeforeRestore(vaultPath)` with no session open. It
  writes such a wipe into the vault, and throws `IOException` while that is not possible.
- `OpenVault.IsRestoredFromCopy` is true for a session that `RecoverSession` opened, whichever password it was.

Wipe-on-duress fires on `Unlock`, `OpenSession` and `ChangePassword` (never on `CheckPassword`, which only checks)
when the opened profile carries `WipeOtherSlotOnUnlock`. The other
slot becomes random bytes, the flag is cleared (re-sealed with the key already derived, with no extra Argon2 time),
and the `<vault>.replaced-*` copies beside the vault are shredded, the recovery copy among them, except one that is
the live vault under a second name, which is only unlinked. `Unlock` and `OpenSession` replace the recovery copy and then
the vault, in the same steps whether or not the password wipes. It is silent and
best-effort on unlock, and a failed write never changes what the caller sees.

Only `ChangePassword` and `RecoverSession` count a wrong password inside the engine. `Unlock`, `OpenSession`,
`CheckPassword` and the `OpenVault` password methods do not: a caller runs them inside `AttemptLimiter.Check` or
`CheckAsync`, as the program does, or they are uncounted. The test `EveryPublicVaultPasswordMethodIsKnown` lists
every public method of the assembly that takes a vault password, so a new one fails that test until it is placed in
one group or the other.

`VaultFullException` (an `IOException`) means the profile no longer fits. Nothing is written in that case.

The stores and sessions of one vault file in a process take turns. An unlock, a password change on the store, a save, a
restore, the creation of a vault and `VaultEraser.Destroy` each run from the first read to the last write before the
next one starts, so a call can wait for the key derivation of another. A store goes by the image it holds when the file
cannot be read or is gone, but throws `IOException` when the file was written or destroyed since it read it.

### OpenVault

An open profile (`IDisposable`). Change `Profile`, then call `Save()`, or `SaveAsync()`, which serializes on the
calling thread and encrypts and writes in the background. A save reads the file again and re-seals only this slot,
with the key derived at unlock, and writes the other slot back byte for byte. `RoomLeft` returns how many bytes the
slot has left for `Profile` as it stands (negative when it no longer fits), so a change that would leave too little
room for routine ones can be refused beforehand. `SaveThenDispose` is the last save before sleep. It returns a
`FinalSave`: `Saved` when the profile was written and the key zeroed, `Failed` when the write failed (the key is zeroed
regardless and the last good save stands), or `NotInTime` while the write is still running, in which case the key is
zeroed as soon as it finishes and the atomic replace leaves the write complete or absent. A repeated call returns the
result of the first, and `AlreadyClosed` means that `Dispose` had closed the session before, so nothing was written. Every
save after the first call throws `ObjectDisposedException`. `Dispose` waits for a write that is still running.

- `CheckPassword(password)` and `ChangePassword(current, new)` act on this slot only, and return false for the other
  slot's password too. False always means a wrong current password. A change interrupted by the session closing
  throws `ObjectDisposedException`, and one the slot keeps changing under throws `InvalidOperationException`, with the
  password left as it was, as does a vault whose settings exceed the change bound of `VaultStore.ChangePassword`. `ChangePasswordAsync(current, new)` is the form for an interface. Like `SaveAsync`, it
  serializes the profile on the calling thread and derives and writes in the background.
- A password change counts as a save of the profile as it was when called. An older save still
  waiting is dropped, and one written meanwhile is kept, with the slot sealed again as it left it.
- A save refuses (`IOException`) to write into a file that no longer holds this session's slot, which happens when the
  vault was replaced while open, or whose slot another session on the same password wrote since this store last read
  or wrote it, which would otherwise drop that session's changes.
- `ReadSync(wallet)` returns the `WalletFiles` this profile kept for that wallet in the sync cache, or null.
  `SaveSync(taken)` keeps the wallet files taken in this session (most recently used first) together with what was
  kept before for the profile's other wallets, dropping removed wallets and any that do not fit. It throws
  `IOException` and leaves the file as it was when another program holds it. Changing the password through the session
  seals its part of the cache again under the new key, when there is a cache file; it creates none.
- `Dispose()` zeroes the key and waits for a save in progress. A save after that throws `ObjectDisposedException`. It
  also overwrites the secret texts of `Profile` (`WalletCredentials.WipeSecrets`), so copy what you still need before it.

### ScanCache

The file beside the vault for Remember sync progress. `PathFor(vaultPath)` is `wallets.cache`. It is always `FileBytes`
long, in two parts of `RegionBytes` (64 MiB), one per vault slot, each sealed with AES-256-GCM under keys derived
(HKDF-SHA256) from its slot's key, and a part nobody wrote is random bytes. A save rewrites the file and copies the
other part byte for byte. `Delete(vaultPath)` overwrites the file and then deletes it. See
[SECURITY.md, Remember sync progress](SECURITY.md#remember-sync-progress).

### VaultImage and OpenedSlot

`CurrentFormat` is 2. `FileBytes` is 524,412. `ReadFile` accepts exactly the v1 or v2 size and `Deserialize`
validates the contents before key derivation. An invalid checksum raises `InvalidDataException`. The layout is

| Offset | Bytes | Contents |
| --- | --- | --- |
| 0 | 20 | Magic, version, slot count, CRC-16 and Argon2 memory, passes and lanes |
| 20 | 262,188 | Slot 0, salt, nonce, tag and 256 KiB of ciphertext |
| 262,208 | 262,188 | Slot 1, same layout |
| 524,396 | 16 | First 16 bytes of SHA-256 over all preceding bytes, absent in v1 |

A v1 image stays unchanged until re-sealed. A successful writable unlock migrates the file and the opened slot.
The other slot retains its original associated data until its next re-seal. A damaged file is restored from the
recovery copy with `VaultStore.CanRecover` and `RecoverSession` (above).

`CreateEmpty`, `WriteSlot` (fresh salt), `FillRandom`, `TryUnlock` (payload and slot index), and
`TryOpen`, which returns an `OpenedSlot` (payload and derived key, for `ResealSlot` with a fresh nonce). Both slots
are tried on every open, so the work is the same whichever slot matches. Dispose an `OpenedSlot` promptly.

### VaultCipher

Argon2id key derivation with bounded parameters (`Argon2Parameters`, with `Default` and `Validate`, which refuses
more than 1 GiB of memory or 8 GiB of memory times passes for one derivation) and AES-256-GCM (`Encrypt`,
`TryDecrypt`), plus `DeriveKey` and `RandomBytes`. `DeriveKey` zeroes the memory it worked in before it returns or
throws. It throws `ArgumentException` for an empty password and `OutOfMemoryException` when the system refuses the
memory or a thread. A `VaultImage` is stricter: an unlock can derive four keys (two
slots, each tried with the password as typed and in its composed form), so it refuses parameters whose memory times
passes, times four, exceeds 8 GiB, which is 2 GiB for one derivation.

### WalletProfile, WalletCredentials, Contact

- `WalletProfile` is what one password opens: `Wallets`, `Contacts`, `ActiveWalletId` (opens first),
  `WipeOtherSlotOnUnlock` (set when creating a duress profile), `ActiveWallet`, and `OfOne(wallet)` for a one-wallet
  profile.
- `WalletCredentials` is one wallet: `Id`, `Name`, `Kind` (`WalletKind.Seed`, `Keys` or `ViewOnly`), `Network`,
  `Mnemonic` and `SeedOffset` (seed), `Address`, `ViewKey` and `SpendKey` (keys and watch-only), `RestoreHeight`
  (change it with `MoveRestoreHeight(height)`, which keeps the lowest height so far in `FirstRestoreHeight`; setting the
  property alone loses it. `LowestRestoreHeight` is the height a written seed needs to find the whole history),
  `DaemonAddress`, `EphemeralWalletPassword`, and the wallet's own `SubaddressCounts` (per account, so a restored
  wallet re-creates what it handed out), `Labels` (`"account/index"` to label), `AccountLabels`, `TxNotes`,
  `FrozenKeyImages` (applied again every time the wallet opens), `BackupNodes` (up to `MaxBackupNodes`, 4), `NodePins` (node address to
  the pin of its certificate, see `NodePin`; `PinFor(address)` answers only for the wallet's node and its backups,
  `SetPin(address, pin)` sets or removes one and refuses a pin that cannot apply, `DropOrphanPins()` drops pins of nodes
  that left the wallet, as `UseNode` does), and `Payments` (transaction id
  to `SentPayment`, holding the payment's `TxKey`, its `Destinations` as `SentDestination` with `Address` and an atomic
  `Amount`, `NeedsCheck` while an interrupted broadcast waits to be checked, the `Account` it was paid from and the `Time`
  it was recorded in Unix seconds, both null when unknown). `RecordPayment(txid, payment)` keeps
  one (lower-case hex id and key, false for anything else) and drops the oldest past `MaxPayments` (300), never one
  with `NeedsCheck`. `CanSpend` is false for watch-only wallets. `WipeSecrets(kept)` overwrites the seed, its passphrase,
  the private keys and the file password in place, except a text that a wallet in `kept` holds too, and literals; never
  save the wallet afterwards. `SameSeedWords(a, b)` compares two seeds without copying them. Nothing in it says real or
  decoy.
- `Contact`: `Id`, `Name`, `Address`, `Note`.
- `MoneroNetwork`: `Mainnet`, `Stagenet`, `Testnet`.

The sealed payload (the internal `SlotContent`) has the same shape for every slot:
`{"v":1,"wipeOther":...,"active":...,"wallets":[{"id","name","type","network","mnemonic","seedOffset","address","viewKey","spendKey","restoreHeight","daemonAddress","nodes","pins","ephemeralWalletPassword","subaddresses","labels","accountLabels","notes","frozen","payments":{"<txid>":{"txKey","destinations":[{"address","amount"}...],"needsCheck","account","time"}...}}...],"contacts":[{"id","name","address","note"}...]}`.
A wallet's kind is `type`, and no real or decoy marker exists. Payload version 1 (`SlotContent.CurrentVersion`) is the
only version written and read. Any other `v`, or a profile without wallets, is refused with `InvalidDataException`.
`frozen` (the key images of frozen coins) is always written, as `[]` when nothing is frozen, `payments` as `{}` when
there are none (`account` and `time` of a payment are left out when unknown, and earlier versions skip them), and `nodes` (up to four backup nodes) is written in every slot, so the shape stays the same for every
slot. An absent `nodes` reads as the current node alone. `pins` (node address to pin) is written in every slot too, as
`{}` when nothing is pinned, and keeps only pins of the wallet's own `https://` nodes; an absent `pins` reads as no pins.
A wallet whose restore height was moved also has `firstRestoreHeight`, the lowest it had. 1.0.10 to 1.1.1 wrote that for
every wallet, and a slot that has it keeps it, so its presence does not tell which version sealed the slot.

### AttemptLimiter and VaultEraser

- `AttemptLimiter(statePath, clock?)` keeps the wrong-password count and slowdown in `attempts.json`. `Begin(password)`
  returns a `GuardResult` (`GuardKind`, the wait, and an `UnlockAttempt` whose `Succeeded()` or `Failed()` settles it,
  the latter returning a `FailOutcome`: another try, or destruction of the vault once auto-destroy reaches its count).
  `Check` and `CheckAsync` wrap a verification and return a `PasswordCheck` (`CheckVerdict` and wait, `IsRight`).
  `Configure(slowdown, destroyAfter)` applies a stronger setting at once and keeps a weaker one as `Pending`
  (`PendingWeakening`, effective after `WeakeningDelay`, 24 hours), which `CancelPending` drops. Failures count toward
  the destroy from the moment it is turned on, and a lower number never leaves more tries than before.
  `CreateSessionGuard()` makes a guard for passwords asked again inside an open profile, counted in memory only. Only
  such a session guard refuses a password it already refused (`GuardKind.KnownWrong`); the app's guard keeps nothing
  of one. `WaitRemaining`, `TriesLeft`, `Failures`, `Slowdown` (`Standard`, `Strict`, `Off`), `DestroyAfter`,
  `DestroyPending`, `MarkDestroyPending`, `CompleteDestroy`, `ForgetRefused` and `VaultCreated` complete the state.
  `Delay(slowdown, failures)` and `FreeTries(slowdown)` give the schedule, and one failure decays every `DecayStep`
  (10 minutes).
- `VaultEraser.Destroy(vaultPath, markPending, complete)` and `DestroyAsync` remove the vault, the versions a write
  replaces, the Restore copies and the sync cache, calling `markPending` before the first file and `complete` after the
  last.

### Other vault types

- `PasswordStrength.Evaluate(password)` returns `(StrengthLevel, bitsEstimate)`, discounting repeats, sequences,
  keyboard runs and very common passwords. `MinimumAccepted` is the floor the program enforces.
- `SeedBackupFile.SuggestedName(now)` names a plain seed backup (`wallet-backup-<yyyyMMdd>-<6 digits>.txt`) and
  `SuggestedEncryptedName(now)` an encrypted one (the same, ending in `.enc`); neither says which wallet it is.
- `SeedBackupText.Format(mnemonic, restoreHeight, network, needsPassphrase, utcNow)` returns the text of a seed backup,
  and `Parse(utf8)` reads the words, the restore height, the network and whether a seed passphrase is needed back out
  of it (null when it holds no line of 12, 24 or 25 words).

### Encrypted seed backup

`EncryptedSeedBackup` seals the text of a seed backup under a passphrase, with the vault's own primitives
(`VaultCipher`: Argon2id and AES-256-GCM, a fresh salt and nonce for every file), so the file is safe to keep in a
folder that a cloud service syncs.

- `Seal(password, plaintext, network, kdf?)` returns the file. `password` is a `PinnedSecret` made by
  `PinnedSecret.FromPassword`, and `kdf` is `Argon2Parameters.Default` (256 MiB, 4 passes, 4 lanes) unless a test gives
  another.
- `TryOpen(password, file, out network)` returns the plaintext as a `PinnedSecret` that the caller disposes, and the
  network the header names. It returns null for a wrong passphrase, for any changed byte, and for a file that is not one
  of these (including one longer than `MaxFileBytes`, 16 KiB, or asking for more than 1 GiB, 16 passes or 16 lanes); the
  cases are not told apart.

The file is binary, with this layout (all numbers in bytes; the integer is little-endian):

| Offset | Size | Field |
|---|---|---|
| 0 | 7 | the format, the ASCII text `XRYPTSB` |
| 7 | 1 | the version, `1` |
| 8 | 1 | the network: `0` mainnet, `1` stagenet, `2` testnet |
| 9 | 1 | the key derivation: `1` is Argon2id, version 1.3 |
| 10 | 4 | the Argon2 memory in KiB (262144 as written by the program) |
| 14 | 1 | the Argon2 passes (4) |
| 15 | 1 | the Argon2 lanes, the degree of parallelism (4) |
| 16 | 16 | the salt, random for every file |
| 32 | 12 | the AES-GCM nonce, random for every file |
| 44 | 16 | the AES-GCM tag |
| 60 | n | the ciphertext, as long as the plaintext |

The plaintext is the UTF-8 text of the plain seed backup (`SeedBackupText`), whose last line holds the words after the
line `25-word mnemonic:`. The first 32 bytes are the associated data of the encryption, so a changed byte in the
network, the cost or the salt fails the tag like a wrong passphrase. The header holds no wallet name, address or word.

To open a file without Xrypt: take the passphrase as typed, in Unicode normalization form C, as UTF-8; derive 32 bytes
with Argon2id (version 1.3, no secret and no associated data) from it, the salt, and the memory, passes and lanes in the
header; decrypt with AES-256-GCM under that key, the nonce, the tag and the ciphertext, with bytes 0 to 31 as the
associated data. For example in Python, with `argon2-cffi` and `cryptography`:

```python
import sys, unicodedata
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

data = open(sys.argv[1], "rb").read()
assert data[:7] == b"XRYPTSB" and data[7] == 1 and data[9] == 1
password = unicodedata.normalize("NFC", input("Passphrase: ")).encode("utf-8")
key = hash_secret_raw(password, data[16:32], time_cost=data[14], memory_cost=int.from_bytes(data[10:14], "little"),
                      parallelism=data[15], hash_len=32, type=Type.ID, version=19)
# AESGCM takes the tag after the ciphertext
print(AESGCM(key).decrypt(data[32:44], data[60:] + data[44:60], data[:32]).decode("utf-8"))
```

## Xrypt.Engine.Memory

- `PinnedSecret` is a pinned byte buffer for passwords and keys, zeroed on dispose. `FromPassword(chars)` encodes the
  password in Unicode normalization form C and keeps the form as typed beside it when that differs. Every `VaultStore`
  and `OpenVault` check tries the typed form first, and a new or changed password is derived from the composed form.
  `SamePassword(a, b)` compares two typed passwords that way. `FromPassword` clears the caller's array once it has
  read it, so the array cannot be used again. `Length` and `ToArray`.
- `CharSecret` is a pinned character buffer (`Span`, `Length`, `RandomHex(bytes)`, `IsDisposed`), with a JSON converter
  that reads and writes it without a string.
- `RamSeal` (`IDisposable`) encrypts a secret kept between uses. `Seal(bytes)` returns AES-256-GCM ciphertext under a
  key that is the SHA-256 of a 1 MiB random pool, derived for each use and zeroed (on Windows the pool stays under
  `CryptProtectMemory` between uses, and its pages are locked where allowed, see `PagesLocked`; a refusal is logged
  once). `Unseal(sealed)`
  returns a `PinnedSecret` that the caller disposes. Disposing zeroes the pool, and nothing sealed under it opens
  again. The constructor throws `CryptographicException` rather than run unprotected, and a use after which the pool
  cannot be protected again zeroes it and ends the seal. An `OpenVault` keeps its slot key this way, one seal per
  session.
- `CrashDumps.Suppress()` (Linux and macOS) sets the core-file limit of this process to zero, hard limit included, so
  the programs it starts inherit it. It leaves the process dumpable, since the desktop portal refuses a non-dumpable
  caller's file dialogs. It returns false when the call was refused, and does nothing on Windows.
- `ProcessHardening` (Windows and Linux). On Linux `Enable()` marks this process non-dumpable, so only root can read or
  trace it, and every monero-wallet-rpc started from then on runs closed the same way; `Track` does nothing.
  `CloseDiagnosticsPort()` starts the program again in the same process with `DOTNET_EnableDiagnostics=0` and returns
  only when that is set already or was refused (`DiagnosticsPortClosed` tells which). `TakeBackTracing()` is the first
  call of the program started that way: it withdraws a permission to trace the process that something in the start
  before gave. `SelfTraced` is true when a debugger was attached when the process was closed, and
  `InsideAccountNamespace` when the process runs in a container or sandbox of an ordinary account, whose programs
  outside may read it all the same. `SelfProtected` is false then, and while it is, no monero-wallet-rpc starts
  (`MoneroProcessManager.BackendNotClosedException`, an `InvalidOperationException` whose message is fit to show). On Windows `Enable()` gives this process, and every child passed
  to `Track(process)` (before or after), an access list that lets other programs of the user only query, wait for and end it, with no opening for
  memory access or remote threads and no changing the list back. Threads keep their default access, and window hooks
  still work. `Enabled`, `SelfProtected` (whether the system applied it to this process), `ChildRefused` and the
  `ChildProtectionRefused` event (raised once, on the starting thread, the first time a child could not be protected),
  and `IsSupported`.
- `InputTrust` (Windows): `IsAction(message)`, `IsPointerUpdate(message)`, `IsTrusted(message, sentByAnotherThread, origin)`,
  `IsFromDevice(sentByAnotherThread, origin)` and `IsText`, which decide the key, button, wheel, pointer and text
  messages that may act while Enhanced Security is on (device, system or UIAccess input only). `TextCredit` tracks the
  two-second window in which text may follow a key press from a device.

## Xrypt.Engine.Files

- `RestrictedFiles` provides owner-only file input and output: `EnsureDirectory` (`0700`, tightening an existing
  folder), `OpenWrite`, `WriteAllBytes` and `WriteAllText` (`0600`, and an existing file is tightened before it is
  written), `AppendAllText` (the open itself refuses a link at the name: `O_NOFOLLOW` on Linux and macOS, and on
  Windows the name is opened without following it and a symbolic link or junction is refused; a missing file is
  created exclusively; another kind of reparse point and other Unix systems keep a check followed by the open),
  `Tighten`, and `TightenTree` (the startup sweep, which never follows symbolic links and leaves a file its owner may
  execute executable for the owner). On
  Windows a file it creates gets a protected access list that admits only the user, SYSTEM and Administrators, and
  `Tighten` applies the same list to an existing file; `EnsureDirectory` and `TightenTree` do nothing extra there. The
  vault, settings and log writers all go through it.
- `SyncedFolders.Find(path)` returns the `SyncedFolder` (the service's name and the folder) that holds `path`, or null.
  It is a best effort over what the computer shows: OneDrive, Dropbox, iCloud Drive, Google Drive, Box, Nextcloud,
  ownCloud, MEGA, Insync and rclone mounts, read from environment variables, a few small local settings files, the
  volume labels, the current user's OneDrive registry key (Windows) and `/proc/self/mountinfo` (Linux). Links are resolved
  before paths are compared, names are compared whole (and without case on Windows and macOS), it uses no network, keeps
  nothing and never throws, and what it cannot tell is "not synced". `Find(path, environment)` and `Roots(environment)`
  take an `ISyncEnvironment` (`SyncEnvironment.Local` is the computer's own), so a test answers from fake roots and fake
  settings files.
- `InstanceLock.TryTake(dataDirectory, out held)` holds `instance.lock` in the data folder open without sharing (an
  exclusive `flock` on Linux and macOS) for as long as the caller keeps `held`, and returns false when another process
  holds it, in any session. `IsHeld(dataDirectory)` tells whether one does.

## Xrypt.Engine.Money

- `XmrAmount.TryParse(text, out xmr, out error)` is culture-independent. `.` or `,` is always the decimal point, never
  grouping, so ambiguous input can only parse lower than intended. `LooksThousandsGrouped`, `Format` (invariant, up to
  `MaxDecimals`, 12).
- `BlockHeight.TryParse(text, out height)` accepts plain digits, or groups of three behind one kind of separator
  (`3,150,000`, `3.150.000`, `3 150 000`), and refuses anything else (`3150000.0`, `31,50,000`).
- `RestoreHeights.ApproximateTip(network, now)` is monero's clock-based chain estimate
  (`wallet2::get_approximate_blockchain_height`, ported from upstream). `ForNewSeed(reportedTip, network, now)` is
  `min(reportedTip, estimate) - SafetyMargin` (720), floored at 0, so a node cannot push a new seed's start past the
  clock. `IsBeyondPlausibleTip` and `HighestRaise` bound a typed or raised height.
  `ForUnspent(scan, current, reportedTip, network, now)` takes the `WalletScan` of `MoneroWalletService.ReadScanAsync` and
  returns a `ScanStart`: the highest height that keeps every unspent coin (`Kind` is `ScanStartKind.Suggested`), or why there
  is none (`NotSynced`, `RecentSend`, `NoCoins`, `NothingToGain`, `Unclear`). Payments below it leave the History.
- `MoneroAddress.Problem(address, network)` returns null or a readable reason (character set, length and prefix only).
  `ChecksumProblem(address, network)` returns null or `NotValidText` after a full decode (Base58, prefix, Keccak-256
  checksum and network); Send runs it before a payment is built.
  `LooksLikeAny(text)` checks the shape of an address of any network, `AddressIn(text)` returns the address a text or
  a `monero:` link holds, or null, `IsSwap(copied, now)` detects a clipboard address replaced by a different one, and
  `IsLookalike(candidate, known)` detects a different address with the same first and last `LookalikeEnds` characters.
- `MoneroAddressKeys.TryDecode` reads the network and kind (`MoneroAddressKind`) and public keys of an address.
- `MoneroUri` handles `monero:` payment links. `Build(MoneroPaymentRequest)` (address, optional `tx_amount`,
  `tx_description`, `recipient_name`), `IsUri(text)`, and `TryParse(uri, out problem)`, which returns a
  `MoneroPaymentRequest` or null with a reason. Parsing is strict. An amount is digits with an optional `.` and up to 12
  decimals (`1,5` is refused, never read as 1.5 or 15), and links with a non-empty `tx_payment_id`, several addresses,
  one of the four known parameters given twice, or a fragment are refused. An empty `tx_payment_id` is ignored, and so
  is any other parameter, even one given twice. The description and recipient name come from whoever made the link, so they
  are cleaned (`ForeignText.Clean`) and shortened to `MaxDescriptionLength` (200) and `MaxRecipientLength` (100).
- `ForeignText` handles text from outside the program as it may be shown. `HasHiddenCharacters(text)` detects control,
  format, line and paragraph separator, private-use and unassigned characters and lone surrogates, by code point, and
  `Clean(text, maxLength)` drops them, collapses white space and cuts between characters.
- `PassphrasePolicy.ForSeed(wasGenerated, userOffset)` returns the offset that is safe to seal: empty for a generated
  seed, and the user's offset byte for byte for an imported one. `ForNewSeed(passphrase)` returns a passphrase chosen
  for a new seed on purpose, exactly as typed, or none. `PassphraseProblem(passphrase, confirmation)` returns null or the
  reason it cannot be used (typed differently twice, white space at either end, or a character above U+FFFF).
  `ImportOffsetProblem(offset)` refuses an imported offset with a character above U+FFFF, and
  `RestoresDifferentlyElsewhere(storedOffset)` is true for a stored offset with one (set by Xrypt 1.0.2 or earlier),
  which other Monero software reads as a different wallet.
- `WalletFiles` holds a wallet's kept files (`Keys`, `Cache`, `Address`) and zeroes them on dispose.
- `KeptWalletFiles` keeps a secure wallet's files in a folder the user chose. `DeriveFilePassword(passphrase,
  mnemonic, network)` derives the files' password with Argon2id (`Kdf`, vault strength, salted with the seed words and
  the network). `NameProblem`, `FolderProblem` (network folders and the program's own folders are refused),
  `IsNetworkPath`, `KeysPath`, `CachePath`, `AnyKept`, `IsSamePlace` (whether two wallets would write the same files),
  `Read`, `Write` and `WriteFailureText` (a short reason for a failed write).
- `EnteredKeys` holds a secure wallet's typed seed offset and file password as `CharSecret`s, which the caller disposes
  once the wallet has opened. The service keeps a copy of the file password until `ReadPoolAgainAsync` or
  `SkipPoolRead`, or the close.

## Xrypt.Engine.Rpc

### MoneroWalletService

The high-level entry point most integrators want. Construct it with `new MoneroWalletService(binary, proxyAddress?)`
or `new MoneroWalletService(binary, WalletRpcOptions)`.

- `GenerateNewWalletAsync(network, daemon)` returns a `GeneratedSeed(Mnemonic, RestoreHeight, PrimaryAddress)`, with
  the backend's ownership checked again once the seed and address are in. `GenerateNewSeedAsync(network, daemon)`
  returns the 25-word seed and a restore height from the node's tip read before the seed exists, through
  `RestoreHeights.ForNewSeed` (capped by the clock, minus `GeneratedSeedRestoreMargin`, 720), or 0 when the node is
  unreachable. The backend's ownership is checked before `create_wallet`.
- `ValidateWalletOpensAsync(secrets)` opens a wallet once (from a seed or keys) and returns its primary address. For
  keys it also proves that they belong to the address, since `generate_from_keys` does not check, so the wallet is
  opened again, where wallet2's key check runs, and a mismatch throws naming the key. `ValidateSeedOpensAsync` is the
  same method under another name, and `ValidateSecureWalletAsync` does the same for a secure wallet.
- `OpenAsync(secrets)` restores into a private session directory (shredded on close), then re-creates the accounts and
  subaddresses recorded in `SubaddressCounts`, up to 1,000 accounts and 10,000 subaddresses in each; past those caps
  nothing is re-created and nothing says so, and an address handed out past them can be handed out again. The
  re-creation runs after the restore, while wallet-rpc already scans with its default look-ahead (200 subaddresses
  past the last one it knows), so a payment to a higher index in a block scanned before the re-creation ends is found
  only at the next restore. `OpenAsync(secrets, resume)` opens kept files instead, so the scan
  continues where it stopped (`Resumed` is then true). Files that do not open, or whose main address is not the one
  recorded with them (and the wallet's own, when known), fall back to the restore. `TakeFilesAsync()` stores the open
  wallet, closes it (an open wallet keeps its keys file locked) and returns its files (`WalletFiles`); the service is
  closed afterwards. It waits for a scan step in progress, so pass a time limit, and returns null with no wallet open.
- **After every open, the wallet has to be read a second time before its balance can be trusted.** wallet-rpc looks at the
  node's waiting transactions once, in the first step of its scan, and takes a payment of this wallet for a stranger's
  when it does not know the coins it spends yet. `GetBalanceAsync` then counts those coins and `PrepareSendAsync` offers
  them again. `PoolReadDue` is true until that is settled. Once `GetHeightAsync` has reached the node's height, call
  `ReadPoolAgainAsync()`: it stores the wallet, closes it, opens it again in its backend and refreshes. It repeats only
  what is missing when it is called again after a failure, and throws `WalletReopenException` when the wallet did not
  open again, so its backend holds none. Prepare no payment while `PoolReadDue` is true. A wallet that opened from kept
  files (`Resumed`) knew its coins from the start. When every payment you recorded is listed as sent by
  `GetWholeHistoryAsync()` (the history of every account) and nothing in it has the type `pool`, `SkipPoolRead()` settles
  it instead.
- `EndAndTakeStoredAsync(address)` is for a backend held up by a node that does not answer, which hears neither
  `SetDaemonAsync` nor `TakeFilesAsync`. It ends the backend and returns the files it stored last, or null when they hold
  no scan (`HasStoredScan`): the backend stores one in `ReadPoolAgainAsync`.
- `GetBalanceAsync(account)`, `GetPrimaryAddressAsync`, `GetHeightAsync`, `GetHistoryAsync(account)`, `RefreshAsync`,
  `IsOpen`.
- Accounts and addresses: `GetAccountsAsync`, `NewAccountAsync`, `GetAddressesAsync(account)` (with `Used`), and
  `NewSubaddressAsync(account, label)`, which returns the index and address.
- `PrepareSendAsync(destinations, account, priority)` returns a `TransferResult` with the exact fee, `TxKey` and
  `TxMetadata`. It builds the signed transaction without broadcasting it (up to `MaxDestinations`, 15 recipients, since
  a transaction has at most 16 outputs), and discarding it cancels the send. `PrepareSendAsync(address, amountXmr,
  priority)` is the one-recipient form. `RelaySendAsync(txMetadata)` broadcasts a prepared transaction and returns its
  hash, and its fee cannot change. `PrepareSweepAllAsync(address, account, priority)` returns a `SweepAllResult` with
  parallel lists, and each metadata entry is relayed. The obsolete single-step send was removed in 1.0.9.
  The prepare methods check only that the address
  is not blank; check it with `MoneroAddress.Problem` and `ChecksumProblem` first, as the program does, since
  wallet-rpc would look a name such as an OpenAlias address up in DNS, outside Tor.
- Proofs: `GetTxKeyAsync(txid)` (throws when the backend returns no key) and `CheckTxKeyAsync(txid, txKey, address)`.
  `SignMessageAsync(message)` (main address) and `VerifyMessageAsync(message, address, signature)`, which requires a
  spend-key signature, while `VerifyMessageWithTypeAsync` also returns `"spend"` or `"view"`.
  `GetReserveProofAsync(amount?, account, message)` (no amount proves every unspent, unfrozen output in that
  account, locked ones included), `GetAllAccountsReserveProofAsync(message)` (across all accounts), and `CheckReserveProofAsync(address,
  message, proof)`, which returns good, total and spent.
- Coin control: `GetCoinsAsync(account)` returns the account's unspent `OwnedOutput`s (amount, key image, transaction
  hash, block height, subaddress, frozen, unlocked), largest first, and `CoinsOf`, `CoinsSpentAsync` and `SpentBy`
  relate coins to a built transaction. `SetFrozenAsync(keyImage, frozen)` freezes or thaws one coin in the running
  backend. `ApplyFrozenAsync(keyImages)` freezes every listed coin the backend has found so far (a coin not scanned yet
  is frozen on a later call) and returns how many are frozen now. A backend restored from the seed starts with nothing
  frozen, so call it after each refresh and right before `PrepareSendAsync`. One that continues from kept files starts
  with what was frozen when they were taken, and `ThawUnlistedAsync(coins, keyImages)` thaws each coin of a
  `GetCoinsAsync` list that the backend holds frozen though the list does not name it and this backend did not freeze
  it, returning how many.
- `SetDaemonAsync(daemon)` validates the address and switches the running wallet to it. It refuses
  (`InvalidOperationException`) an `https://` node on another computer, whose certificate only a launch can read
  first. `SetDaemonPinnedAsync(daemon, pin)` switches to an `https://` node under a pin (`NodePin`): wallet-rpc is
  sent `ssl_allowed_fingerprints` with `ssl_allow_any_cert` false and refuses any other certificate, as after a
  pinned launch (probed with monero-wallet-rpc 0.18.5.4). `SetDaemonWithoutCertificateCheckAsync(secrets, daemon)`
  switches without a certificate check. For an `https://` node on another computer it requires that `secrets` (the
  open wallet's `WalletCredentials`) records that the user chose to use that node unchecked (`IsUnchecked`, set by
  `MarkUnchecked`), and throws `InvalidOperationException` otherwise; an `http://`, loopback, `.onion` or `.i2p` node
  needs no such record; `RequireCertificateOptOut(secrets, daemon)` applies the same rule. `ssl_allow_any_cert` true is sent only
  for such a node, an `https://` node on this computer and an `.onion` or `.i2p` node. The node is trusted only when it is on
  this computer and every listener on its port runs under the program's own account, and the launch follows the same
  rule, writing `untrusted-daemon=1` into monero-wallet-rpc's session config file (never onto its command line) for any
  other node.
  `RescanSpentAsync` sends every key image to the node and is refused unless `NodeIsLocal`, the node's listeners run
  under the program's own account, and every process listening on its port runs one program file named `monerod`
  (`monerod.exe` on Windows), checked at the call. Only the name is compared. `GetKeysAsync` and `GetPrivateKeysAsync` return the mnemonic
  and keys.
- `BackendExited` reports that the wallet-rpc child died under an open wallet. `IsLocalTestChain` is true when the open
  wallet syncs from a private regtest chain on this computer (see `MoneroDiagnostics.IsLocalTestChainAsync`), so label
  it as such rather than as its address's network. `KillBackendNow` and `KillAllBackendsNow` end backends at once for
  the sleep path.
- `CloseAsync` and `DisposeAsync`. Always dispose, since that shreds the session directory.

### Offline signing

`new OfflineSigning(wallet, network, savedAddresses?, memory?)` runs the steps between a watch-only wallet with a node and
the full wallet on a computer without one, each on an open `MoneroWalletService`. Give the signing side
`savedAddresses` (`WalletCredentials.SavedAddresses`), or change to any account but the first is refused, and one `SignedMemory`
per unlock, so a payment signed twice is noticed after a restart of the backend too.

- Watch-only side: `ExportOutputsAsync`, `ImportKeyImagesAsync` (a `KeyImageImport`; it needs the user's own monerod on this
  computer, because the node sees every key image), `PrepareAsync` (an `UnsignedPayment`; refused while a coin has no
  key image), `ReadSignedAsync` (a `SignedPayment` to confirm) and `BroadcastAsync`.
- Signing side: `ImportOutputsAsync`, `ExportKeyImagesAsync`, `ReviewAsync` and `SignAsync`. `ReviewAsync` returns a `PaymentReview`
  read from the payment itself: its `Recipients` (`ReviewedRecipient`), `Fee`, `Change`, `ChangeAccount`, `Total`, `Repeated`
  (`RepeatedPayment`) and `Refusal`. Show all of it; `SignAsync` signs only a review whose `Refusal` is empty. Both refuse a
  wallet with a node, and `ReviewAsync` a monero-wallet-rpc older than 0.18.5.3.
- Every file is `OfflineFile` text, encrypted under a key both copies derive from the view key, with its
  `OfflineFileKind` and network in the clear. `ReadText(path)` reads one of at most `MaxFileBytes` (16 MiB). A refused file or
  step throws `OfflineSigningException`, whose `Problem` is an `OfflineProblem` and whose message is safe to show and log.

### MoneroProcessManager and WalletRpcOptions

`MoneroProcessManager` is the lower level. It starts `monero-wallet-rpc` on a random loopback port with per-session
random Digest credentials (written to a `0600` `--config-file` in a `0700` session directory, shredded once the server
is ready, never on the command line; the node address, proxy and node flags go into the same file), puts `--log-file` and `--shared-ringdb-dir` in that directory, and sets the
working directory to it. The child serves its RPC over TLS (`--rpc-ssl enabled`) with a P-256 key and self-signed
certificate made for the session, written `0600` beside the config file and shredded with it once the server is
ready. `Endpoint` is therefore `https://127.0.0.1:<port>`, and the client the manager returns accepts only that
certificate. The constructor that pins a server certificate is internal, so a `MoneroRpcClient` built by a caller
for that endpoint fails the handshake; use the client the manager returns. `StartFromSeedAsync`, `StartFromFilesAsync` and `StartServerAsync` start it, and `StopAsync`,
`KillNow` and `DisposeAsync` end it.

- `EnsureBackendIsOurs()` throws unless the child is alive and owns every listener that could answer on its port
  (Linux, Windows, macOS). It fails closed, so "cannot tell" counts as no. It runs when the server first answers and again
  right before the seed is sent. Call it before any other call that carries a secret.
- A 401 during readiness, or another program answering on the port, throws `BackendPortTakenException` (an
  `InvalidOperationException`). A launch then tries a new port, up to three in all, and fails only after the third.
  Nothing is sent to whatever held the port.
- The binary must be a fully qualified path (`ExecutableLocator.EnsureLaunchable`). The child is tied to the parent
  with a kill-on-close job object on Windows and with util-linux `setpriv --pdeathsig SIGKILL` on Linux when it is
  present. On macOS, and on Linux without `setpriv`, a child outlives a parent that dies without stopping it, until
  `ShredOrphanedTempDirs()` at the next start ends it.
- `ShredOrphanedTempDirs()` sweeps what a crashed session left. Call it once at startup under a single-instance guard.
- Each launch asks the node whether it is a local test chain, and if so (`IsLocalTestChain`) passes
  `--allow-mismatched-daemon-version`, which regtest needs.

`WalletRpcOptions` holds `ProxyAddress` ("IP address:port" of a SOCKS proxy, spoken as SOCKS4a, for node traffic, such as Tor) and
`AllowMismatchedDaemonVersion`, for testing only, which forces the flag for any node (a local `monerod --regtest` does
not need it, since it is detected).

### MoneroRpcClient

A thin JSON-RPC client with a hand-built envelope that omits null `params`. Credentials are offered only to a `Digest`
challenge and never through a proxy. Errors are `MoneroRpcException`, with `Code`, a `Message` (the method and the
backend error, safe to show and log) and `Diagnostics` (the redacted request and response, kept out of logs because it
can identify a wallet). A call answered 401 is sent again up to twice, since wallet-rpc checks the login before it runs a call and
refuses a right one now and then when calls overlap; `GetVersionAsync`, the readiness probe, is not. The calls that carry a
seed, a private key or a wallet password (`QueryKeyAsync`, `OpenWalletAsync`, `CreateWalletAsync`,
`RestoreDeterministicWalletAsync`, `GenerateFromKeysAsync`) use a connection of their own and are followed by a longer `get_version`
over it, which overwrites the buffers they passed through. A call that runs into the client's time limit throws `TimeoutException`; only the caller's own token ends one with an
`OperationCanceledException`. `AtomicToXmr` and `XmrToAtomic` are range-checked. The result records mirror the wallet-rpc
answers: `GetBalanceResult`, `GetAddressResult` with `AddressInfo`, `CreateAddressResult`, `GetAccountsResult` with
`AccountInfo`, `CreateAccountResult`, `SignResult`, `VerifyResult`, `CheckReserveProofResult`, `GetTransferByTxidResult`,
`GenerateFromKeysResult`, `GetHeightResult`, `QueryKeyResult`, `GetTxKeyResult`, `GetVersionResult`, `CheckTxKeyResult`,
`TransferResult`, `KeyImageList`, `RelayTxResult`, `SweepAllResult`, `GetTransfersResult` with `TransferEntry`,
`IncomingTransfersResult`, `OwnedOutput`, `SubaddressIndex` and `TransferDestination`.

### Node addresses and probes

- `DaemonAddress` is the one definition of a valid node URL (`TryParse`, `IsValid`). `IsLoopback(address)` is true for
  `localhost` or a loopback IP (`127.0.0.0/8`, `::1`, and `127.0.0.0/8` mapped into IPv6 as `::ffff:127.x.y.z`). An address must read the same to `System.Uri` and to
  monero-wallet-rpc's parser, so it may hold no user information or `@`, backslash, query, fragment, `%` escape, white
  space, control or non-ASCII character, and the host epee would take must be the URI's host (brackets only around one
  IPv6 host right after `://`). It needs an explicit port from 1 to 65535, followed by nothing or a single `/`, since
  wallet-rpc reads a missing port as 0 and ignores a path.
- `ExecutableLocator.FindOnPath(fileName, pathVariable)` returns an absolute path or null, skipping relative entries.
  `ResolveConfigured(text, pathVariable)` keeps a full path, looks a bare name up on PATH, and passes anything else
  through unchanged. `EnsureLaunchable(path)` throws `FileNotFoundException` unless the path is fully qualified and
  exists.
- `MoneroDiagnostics.ProbeWalletRpcAsync(binaryPath)` runs `--version` under the same full-path rule as a launch.
  `ProbeDaemonAsync(daemonUrl, proxy)` returns the node's own height from GET `/get_info` over the same route as
  wallet-rpc. `ProbeDaemonInfoAsync(daemonUrl, proxy)` returns a `DaemonProbe` (`Height`, `TargetHeight`,
  `Synchronized`, `SynchronizedKnown`, `NetType`, and `StillSyncing` when the node says it has not caught up, in which
  case its height is not the chain's tip). Without a pin or a `NodeTrust` they go by `NodeTrust.For(daemonUrl, null, false)`. `IsLocalTestChainAsync(daemonUrl, proxy)` is true only for a loopback node
  whose `/get_info` reports `nettype: "fakechain"` (what `monerod --regtest` runs) and whose port only programs of the
  program's own account listen on (never on macOS, where that cannot be read). A remote node is never asked, and any
  failure is `false`, with a 5 s timeout. `ProbeLocalTestChainAsync(daemonUrl, proxy)` returns a `LocalTestChain`
  (`Yes`, `No` or `Unknown`) that tells a node that answered as something else from one that could not be asked or did
  not answer in JSON. A local node is asked directly.
- Each probe above also takes a `pin` (`ProbeDaemonInfoAsync(daemonUrl, proxy, pin)` and the like). With one, the node
  is accepted only when its leaf certificate is the pinned one, whatever its chain or name (the rule wallet-rpc
  applies), and any other certificate raises `NodeCertificateChangedException` with the `Fingerprint` the node showed,
  which `IsUnverifiedTls` never counts as an unverified certificate. `IsUnverifiedTls` is true for any failed handshake, a
  port that speaks plain HTTP included; `ShowsItsOwnCertificateAsync(failure, daemonUrl, proxy)` then reads the certificate
  by the same route and is true only for a node that shows one no authority vouches for. `ReadCertificateAsync(daemonUrl, proxy)` runs the
  TLS handshake of an `https://` node only, refuses it, and returns the `NodeCertificate` it showed (`Fingerprint`,
  `IssuedTo`, `IssuedBy`, `ValidUntil`, `Vouched` when a trusted authority vouches for it and the name), so the node
  receives no request. None of these handshakes downloads a certificate or revocation data (the chain is built from
  what the node sends and the certificates on this computer) or resumes an earlier TLS session.
- `NodeTrust` says how a node's certificate is checked: `Pinned(pin)`, `NotChecked` or `ReadFirst` (`Kind` is a
  `NodeTrustKind`, `Pin` the pin of a pinned trust). `For(address, storedPin, skipped)` gives the trust a launch
  applies (a stored pin wins, then a skip, then read first for an address that `ReadsFirst`: an `https://` node that
  can be pinned and is not on this computer). The default value of the type reads as pinned without a pin and is
  refused everywhere. `MoneroRpcClient.SetDaemonAsync(address, trusted, trust)` is the live switch under a trust:
  pinned sends the pin, not checked sends `ssl_allow_any_cert` for an `https://` node, and read first is refused
  for a node that `ReadsFirst`. `SetDaemonAsync(address, trusted)` applies `For(address, null, false)`.
- `NodePin` reads and checks pins: the SHA-256 of the DER leaf certificate as 64 lower-case hex digits
  (`IsPin`, `Of(certificate)`), `TryParse(text)` for a typed or pasted fingerprint (any case, with or without colons
  or white space, after an optional `...=` label), `CanPin(address)` for an `https://` node that is not an `.onion` or
  `.i2p` name, and `Grouped(pin)` for display.
- `NodeProtections.Of(address, storedPin, skipped, readThisSession)` names how the connection to a node is protected, as a
  `NodeProtection`: `HttpsPinned` (a stored pin), `HttpsNotChecked` (the user chose not to check), `HttpsReadThisSession`
  (the certificate read at the start), `HttpPlain`, `Onion`, `I2p` (a name that authenticates the node), `Local` (a node on
  this computer), or `None` for an invalid address and for an `https://` node nothing has decided yet. A pin wins over a
  skip, and a skip over a read. `IsPlainHttp(address)` is true for an `http://` node on another computer.
- `LoopbackListeners.HeldByAnotherAccount(port)` is true when a program of another account on this computer listens on
  that loopback port (IPv4 or IPv6, a loopback address or all addresses). It is also true when the owner of a listener
  on the port cannot be read on two reads in a row (macOS, for one). It is false when nobody does or when only this
  account's programs do.
- `NodeProbe.ForUnsavedSettings(networkMode, proxyField, daemonUrl)` returns the route a node check takes for
  connection settings not saved yet (`ModeDirect`, `ModeBuiltInTor`, `ModeOwnProxy`): `StartBuiltInTor`, or `Proxy`
  ("IP address:port", null for direct). A loopback node is always direct. With the user's own proxy chosen and none usable
  typed, it throws `InvalidOperationException` and nothing may be sent. `IsSocksHostPort(text)` accepts IP address:port with
  a port from 1 to 65535 (digits only) and no scheme, where the address is a dotted IPv4 address or a bracketed IPv6
  address, never a name, since the backend speaks SOCKS4a to the proxy (no user before an `@`, no path, no space).

## Xrypt.Engine.Provisioning

- `WalletRpcInstaller(installRoot, proxyAddress?)`. `InstallAsync(progress?, ct)` returns an
  `InstalledWalletRpc(Path, Version, VersionLine)`. It fetches `OfficialHashListUrl` (getmonero.org `hashes.txt`),
  verifies its clearsigned OpenPGP signature against `MoneroSigningKeys.Trusted`, picks this platform's CLI archive
  from the signed list, downloads it from `OfficialDownloadBase`, requires the signed SHA-256, extracts only
  `monero-wallet-rpc`, runs `--version`, and moves it to `<installRoot>/v<version>/`, removing older versions. A version
  below `MinimumVersion` is refused, and so is a validly signed list older, by version or by signature time, than the
  newest one verified for this folder before. That record is `<installRoot>/verified-release.json` (its type is
  internal); it is not signed, a record that cannot be read stops the install, and deleting it starts it again. The
  binary is hashed through a handle held open through the trial run and again after the move, and `install.json`
  records that hash. Every failure is a `WalletRpcInstallException` with a message fit to show, and
  leaves nothing installed. `InstallProgress(Stage, BytesDone, BytesTotal)` reports an `InstallStage`.
- `FindInstalled(installRoot)` returns the installed binary or null. `FindInstalledVerified(installRoot)` returns the
  newest installed binary that still matches the SHA-256 in its `install.json`, with nothing else in its folder, or
  null.
- `RegisterManagedRoot(installRoot)` names a folder this process's installer writes to, and the constructor does it for
  its own folder. `IsInstallerManaged(binaryPath)` is true for a binary under such a folder with an `install.json`
  beside it, and a link on the way that leads out of the folder does not count. `EnsureMatchesManifest(binaryPath)`
  throws `InvalidOperationException` when an installer-managed copy no longer matches its manifest. Every other binary
  is the user's own copy and goes to `ReleaseVerifier.EnsureTrusted`, and an `install.json` outside the registered
  folders is ignored, since it is not signed and whoever can write the folder could have written it.
  `MoneroProcessManager` calls this before every launch. A caller that runs a sealed copy of the file passes the SHA-256 it
  took of that copy, so what is checked is what runs. A host that launches an installed copy without constructing
  the installer must call `RegisterManagedRoot` at start, or its installed copy is treated as the user's own.
- `ReleaseVerifier.Policy` (a `BinaryTrustPolicy` with `PinnedHash(path)` and `RequireSafeLocation`, null by default,
  in which case nothing is checked) is what the host decides about a monero-wallet-rpc or tor that the installer did not
  put there. `EnsureTrusted(path, what)` throws `InvalidOperationException` unless the file has the recorded hash and,
  when asked, sits where no other account can change it. `UnsafeLocationReason(path)` says why a location is refused,
  or returns null. `Sha256Hex(path)`.
- `MoneroSigningKeys.Trusted` holds binaryFate's RSA keys, read from the copy of Monero's `binaryfate.asc` embedded in
  the assembly and accepted only if they are exactly the pinned `BinaryFatePrimary` and `BinaryFateSubkey`
  fingerprints.
- `MoneroReleaseList.Parse(signedLines)` returns `MoneroCliArchive(FileName, Platform, Version, Sha256)` entries for the
  CLI builds. `Select(signedLines, platform)`, `CurrentPlatform()`, `PlatformName(os, arch)` (`win-x64`, `linux-x64`,
  `linux-armv8`, `mac-armv8` and others) and `WalletRpcFileName(platform)`.
- `TorInstaller(installRoot, proxyAddress?)`. `InstallAsync(progress?, ct)` returns an
  `InstalledTor(Path, Version, VersionLine)`. It asks Tor Project's update channel (`OfficialUpdateChannel`) which Tor
  Browser release is current, accepted only as a plain version number of at least `MinimumVersion` (15.0) and not older
  than a Tor already installed or than the newest release verified for this folder before (`verified-release.json`,
  as for `WalletRpcInstaller`, compared again by signature time once the list verifies), verifies that release's `sha256sums-signed-build.txt` (from `OfficialDistribution`)
  against its detached signature with `TorSigningKeys.Trusted`, downloads this platform's Tor Expert Bundle, requires
  the signed SHA-256, unpacks only what tor needs, runs `--version`, and moves it to `<installRoot>/v<version>/`. Every
  failure is a `TorInstallException` and leaves nothing installed. `FindInstalled(installRoot)` returns the installed
  binary (`TorFileName`) or null. `FindInstalledVerified(installRoot)` returns the newest installed binary whose files
  still match the SHA-256 values in its `install.json` (the binary and every file of the verified bundle, with nothing
  else in its folder), or null. `RegisterManagedRoot`, `IsInstallerManaged` and `EnsureMatchesManifest` work as on
  `WalletRpcInstaller`, and any other tor goes to `ReleaseVerifier.EnsureTrusted`. `TorProcess.StartAsync` calls it
  before every launch and points the loader at the binary's folder only for an installer-managed tor. The install also
  takes the bundle's bridge transport, lyrebird with its `pt_config.json`, into `<version>/pluggable_transports/`, runs
  `lyrebird -version` and records both hashes in `install.json` (`transports`), which every check of the install hashes
  again. `TransportsFor(torBinary)` returns a `TorTransportSet(Lyrebird, Available, BuiltIn)` for an installer-managed
  tor whose files match and whose lyrebird sits in a safe location, or null. `TransportsShownFor(torBinary)` returns the
  same for a screen that only shows the choices: it checks the recorded `pt_config.json` and that lyrebird is there, but
  does not hash tor and lyrebird again, which every launch does. `RecordsTransports(torBinary)` says whether the install
  has them at all (one made before them does not).
- `TorTransports`: the layout (`FolderName`, `ConfigName`, `LyrebirdFileName`), the built-in types (`BuiltInTypes`:
  obfs4, snowflake, meek) and `TransportOf(type)`. A transport counts as available only where the bundle's
  `pt_config.json` runs lyrebird for it.
- `TorReleaseList`: `CurrentPlatform()`, `ParseCurrentVersion(json)` (which refuses anything but a plain version), and
  `Select(signedLines, platform, version)`, which returns a `TorBundleArchive(Platform, Version, FileName, Sha256)`.
- `TorSigningKeys.Trusted` holds the Tor Browser Developers key embedded in the assembly, accepted only for the pinned
  `TorBrowserPrimary` and `TorBrowserSigningSubkey` fingerprints, and only the signing subkey may sign.
- `PgpRsaKey` (with a key's `Fingerprint`) and `SignatureCheckException` are public for these. The OpenPGP reader
  itself is internal.

## Xrypt.Engine.Tor

- `TorProcess` (`IAsyncDisposable`): `new TorProcess(torBinary, dataDirectory, socksPort = 0, isolatedPorts = null)`.
  `StartAsync(progress?, timeout, ct)` runs tor as a SOCKS-only client (no relay, no control port, every system torrc
  ignored) and reports `TorBootstrap(Percent, Summary)` until it is connected. `SocksAddress` (`127.0.0.1:<SocksPort>`)
  is what `WalletRpcOptions.ProxyAddress` takes. `IsolatedPorts` are further SOCKS ports (a 0 asked for picks a free
  one), each never sharing a circuit with another port's streams, one per wallet. `Exited` says when it died.
  `StopAsync` and `DisposeAsync` end it, and it is tied to the parent process either way.
- `TorDiagnostics.ProbeTorAsync(binaryPath)` runs `--version` (full paths only, like every launch).
- `TorBridgeLines.Parse(text)` reads pasted bridge lines into a `TorBridgeLinesResult(Lines, Errors)`, and
  `ParseLine(line, out error)` one line into a `TorBridgeLine(Transport, Line, IsIPv6)`: a transport of `Transports`
  (obfs4, webtunnel, meek_lite, snowflake) or none, an IP address and port, an optional fingerprint and key=value
  options, visible ASCII without quotes, backslashes, `#` or backticks, at most `MaxLines` (10) of `MaxLineLength`
  (1024). Nothing is used while `Errors` holds anything; each error starts "Line N:".
- `TorBridgeConfig.Resolve(mode, pastedLines, torBinary)` turns a choice of `Modes` (none, `Obfs4`, `Snowflake`,
  `Meek`, `Custom`) into the bridges of one start, or null for none, and throws `InvalidOperationException` with a
  message for the user when the tor cannot serve them (a transport needs an installer-managed tor with its transports).
  `Torrc(windows)` is the text `TorProcess.StartAsync(..., bridges)` writes to the file it passes as `-f`, with
  lyrebird named relative to tor's folder, which is then tor's working directory.

## Xrypt.Engine.Pricing

- `RateAdapter` describes one price service (`Id`, `Name`, `Host`, `Note`, `Currencies`, `AnswersAllCurrencies`,
  `Supports`, `RequestUri(currency)`, `TryParse(currency, body, out rates)`). `CoinGeckoAdapter`, `CoinpaprikaAdapter`
  and `KrakenAdapter` are the three services, listed in `RateAdapters.All` and found by `RateAdapters.Find(id)`.
  `FiatCurrencies.All` is USD, CAD, EUR and GBP.
- `RateFetcher.FetchAsync(adapter, currency, proxy, ct)` makes one `GET` through the given route with no redirect, cut
  off after `Timeout` (10 seconds) and `MaxBodyBytes` (32 KiB), and throws `RateException` for anything that is not the
  documented answer.
- `RateFeed` (`IDisposable`) schedules the requests (`IntervalMs`, `RetryMs`, `MinSpacingMs`) and holds the `Latest`
  `RateSnapshot(ProviderId, Rates, TakenAt)`, with `Age`, `AgeOf`, `LastFailed`, `IsAsking`, `TickAsync`, `Reset`,
  `Refresh` and a `Changed` event.

## Xrypt.Engine.Browser

The Browser link and `monero:` links ([docs/BROWSER-LINK.md](docs/BROWSER-LINK.md)).

- `CompanionProtocol` is version 1 of the messages. `Parse(utf8Json, via?, out error)` returns a
  `CompanionRequest(Id, Type, Via, Uri, Origin, Label, Address)` (with `CompanionRequestType` `Status`, `Show`, `Pay`,
  `Receive` or `Copy`, and `CompanionCaller`), or null and
  a `CompanionError(Code, Message)` (codes in `CompanionErrors`, whose `All` lists every code, `watch-only` among them, though the program never sends it).
  Parsing is strict: one JSON object, `"v": 1`, an id of 1 to 64 letters, digits, `-` or `_`, a known `type`, no field
  twice, and at most `MaxRequestBytes` (`MaxLocalRequestBytes` on the local channel, where `Serialize` can take six
  bytes for a character). A `pay` needs a `monero:` link that passes `CleanPaymentUri` (at most 4096
  characters, nothing hidden in it), `origin` is reduced to `scheme://host[:port]` (an ASCII host, an IPv6 address in
  brackets) by `NormalizeOrigin`, which returns null for a host .NET reads as localhost that was not written that way,
  a `label` is cleaned by `CleanLabel` (at most 40 characters), and a `copy` needs an `address` that passes
  `CleanAddress` (a standard address or subaddress of 95 characters and nothing else). With `via` given (the native
  host's own knowledge of its caller) a `"via"` field in the request is ignored, and without it the field is required
  (the local channel).
  `Serialize(request)`, `Ok(id, body?)`, `Fail(id, error)`, `RebuildReply(reply, request)` (the reply as the browser
  gets it, with only the fields of that kind of request, each checked, or null when it is not a usable answer),
  `TryReadId(json)`, `HostOf(origin)`, `SiteForDisplay(origin, includeScheme)` (the host for a screen: an
  internationalized name as its ASCII form followed by the Unicode form in brackets, and empty for a name that mixes
  alphabets in one label or holds hidden characters, which `Parse` refuses as an `origin`), and
  `IsInsecureOrigin(origin)` (a plain http page off this computer, following the browsers' rule).
- `NativeMessaging` implements the browsers' framing (`ReadAsync` returns null at a clean end and throws
  `InvalidDataException` past `MaxIncomingBytes` or on a cut message, and `WriteAsync`). `CompanionWire` handles one
  line per message on the local channel (`ReadLineAsync(stream, maxBytes)`, `WriteLineAsync`).
- `CompanionEndpoint.ForDataDirectory(dir)` says where the program listens: `PipeName`, a named pipe on Windows derived
  from the user, session and folder, or a Unix socket in `$XDG_RUNTIME_DIR` or the data folder elsewhere.
  `CreateServer(maxInstances, first)` (on Windows the first instance fails if the name is taken), `CreateClient()`,
  `RemoveLeftoverSocket()`, and `IsUsable` (false where a socket's path would be too long). Clients use
  `PipeOptions.CurrentUserOnly`, and on Windows the server's access list allows only the user and refuses network
  logons. `PeerRunsProgram(pipe, expectedProgram)` (Linux and macOS) is true when the process at the other end of a
  connected socket runs as this user from that program file, read from the kernel (`SO_PEERCRED` and
  `/proc/<pid>/exe`, or `LOCAL_PEERPID` and `proc_pidpath`); what cannot be read counts as another program.
  `ParentRunsProgram(expectedProgram)` (Linux) asks the same about the process that started this one.
  `PeerRunsProgram(pipe, expectedProgram, out replaced)` also says whether the peer runs that program from a file an
  update replaced since it started (`<path> (deleted)` on Linux), which still counts as another program.
  `CompanionClient.SendAsync(endpoint, request, connectTimeout, replyTimeout)` returns the reply, or null when
  nothing listens, throws `UnauthorizedAccessException` when the listener does not run from the caller's own program
  file (`CompanionProgramReplacedException`, a subclass, when it runs from that file as it was before an update
  replaced it), and on Windows lets the answering process take the foreground.
- `NativeHost`: `TryIdentifyCaller(args, out looksLikeHostLaunch)` (Chrome's and Firefox's command lines, the
  Browser link extension ids only), `new NativeHost(caller, forward, launchApp, startWait?, appRunning?,
  programReplaced?)`,
  `RunAsync(stdin, stdout)`, and `HandleAsync(message)`, which never throws and rebuilds replies with `RebuildReply`. A
  `pay` or `show` for a program that is not running starts it with `launchApp`, and one that is running but busy is
  waited for. `RunAsync` answers at most 20 messages a minute, then replies `too-many` and ends. A forward that throws
  `CompanionProgramReplacedException` is answered with `ProgramReplacedSentence` and reported to `programReplaced`.
  `RefuseAllAsync(stdin, stdout, error)` answers every message with one refusal and forwards nothing.
  `OneStartAtATime(launchApp, guardPath)` wraps `launchApp` so that of the hosts a browser starts at once, the one
  that opens the lock file `guardPath` without sharing starts the program and keeps the file open until its process
  ends (a failed start lets go at once), and the others report a start under way and wait. Without a folder for the
  file the host starts the program itself.
  `BackgroundStarter.Launch(exe)` starts the program outside the browser's job or process group, and
  `AllowForeground(processId)` passes the foreground right.
- `BrowserParent` checks the program that started the native host. `IsVerified(caller)` is true when the parent
  process is a browser that may speak for that caller: on Windows `chrome.exe`, `msedge.exe` or `brave.exe` (Chrome)
  or `firefox.exe` (Firefox), past the `cmd.exe` Chrome starts a host through, with a valid Authenticode signature
  of its maker and the same file name in its signed version information; on Linux and macOS by the file name of the
  parent's program alone, from one list per system (docs/BROWSER-LINK.md). `ParentWasReplaced(caller)` is true on
  Linux when the parent is such a browser by name whose program file an update replaced; it is still refused.
  `IsRequired(settingsPath)` is false only when the top level of that settings file holds
  `"BrowserParentCheck": false` (`SettingName`); anything else, an unreadable file included, keeps the check on.
  `Admits(caller, settingsPath)` combines the two. A parent that cannot be read counts as not a browser.
- `CompanionAccess.Decide(request, connectedBrowsers, ...)` returns a `CompanionAccessDecision` for a request from a
  caller, with `BrowserKey`, `PairingKey` and `ExtensionIds` naming each caller's entries.
- `BridgeRequestGate` holds the one receive-address allowance. `TryTake(owner, caller, host)` takes an allowance for
  that caller and site, `Allow()` grants the pending one, `AskedHost` and `AskedCaller` describe it, and `Clear()` and
  `Forget(caller)` drop it. An allowance lasts `Lifetime` (two minutes). `LabelFor(label, origin, saveSiteNames)`
  builds the address label.
- `OfficialSource`: the fixed addresses Xrypt is published at (`Organization`, `RepositoryUrl`, `ReleasesUrl`,
  `BrowserLinkUrl`, `RepositoryText`) and `IsOfficial(url)`, which accepts exactly those addresses. Settings, About shows
  them, and the same address is written into every assembly (`RepositoryUrl` assembly metadata) and into both installers.
- `BrowserRegistration`: `HostName`, `ChromeExtensionIds`, `FirefoxExtensionIds`, `ManifestJson(browser, exe)`,
  `ManifestPath(browser, paths)`, `RegistryKey(browser)`, `Status(browser, exe, paths, registry)` returning a
  `RegistrationState` (`NotRegistered`, `Registered`, `Elsewhere`, `Unsupported`), and `Check(...)` returning a
  `RegistrationCheck(State, Target, Altered)` (the program a registration leads to, and whether it was changed outside
  the program). Neither throws. What cannot be read leads `Elsewhere`, and the manifest's path must be exactly the
  executable (a relative or roundabout path, a linked manifest, or a relative or network registry value leads
  elsewhere). `Register`, `Unregister`. `BrowserPaths(Home, ConfigHome, DataHome, AppLocalData, CurrentDesktop?)`
  (`ForCurrentUser`), `CompanionBrowser`, `IUserRegistry` and `WindowsUserRegistry` (HKCU only, and a value that is not
  text throws `InvalidDataException`).
- `BinaryIdentity` compares a registration's program file with the running program. `Sha256(path)` reads the whole
  file (a regular file on a local drive, up to `MaxBytes`), `Compare` returns a `FingerprintMatch`, and
  `LocalPath(path)` returns null for a share, a mapped network drive, a device or a relative path, which is then never
  opened. `FingerprintPass.Hash` reads each file once per check.
- `MoneroLinkRegistration`: `IsSupported` (Windows, Linux), `Status` (never throws, and a COM, DDE or other-verb handler
  beside the command leads elsewhere), `CurrentHandler` (what opens links now), `Register` (which refuses a path with
  `%` or a quote on Windows), `Unregister` (which leaves another program's, or another copy's, registration alone),
  `WindowsUserChoiceOverrides(registry)` and `WindowsCommand(exe)`.

## Xrypt.Engine.Logging

- `Log`: `Initialize(dir)`, `Info`, `Warn` and `Error`, and `InfoOnce`, `WarnOnce` and `ErrorOnce` for messages logged
  once per process. A thread-safe file logger. Never log secrets, or anything that differs between the two profiles of
  a vault (nodes, restore heights, send events).
- `LogScrubber.Redact` removes seeds, passwords, keys and signed transaction blobs from RPC JSON by structure. Text that
  is not JSON comes back unchanged, and text that does not parse but starts as JSON or names a secret key comes back as
  `(redacted)`.
- `SteadyClock` gives timestamps for waits that changing the computer's clock cannot move (`Now()`,
  `Elapsed(start, end)`, `DelayTicks(ms)`, `IsDue(deadline, now)`), and `ElapsedSince(start, startUtc, now, nowUtc)`,
  the longer of the monotonic and the wall-clock time, for a wait that must also count a sleep, which the monotonic
  clock of Linux and macOS does not.

## Lifetime and threading

- `MoneroWalletService` and `MoneroProcessManager` own a child process. Always dispose them (`await using`), including
  on failure paths, or an RPC process and its session directory leak.
- Every async method accepts a `CancellationToken`. Cancellation stops calls in flight but still cleans up on dispose.
- The vault file is written atomically (a temporary file, fsync, rename). One process should own a vault at a time. Within
  it, any number of stores can (see `VaultFullException` above for how they take turns).
- The library needs the external, user-verified `monero-wallet-rpc` binary and a reachable `monerod`. Nothing
  Monero-cryptographic is reimplemented here, by design.
