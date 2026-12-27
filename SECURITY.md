# Xrypt security model

This document describes what Xrypt protects, how it does so, and where each protection stops. A wallet
exists to keep money safe, and money is most often lost when software is trusted for more than it
guarantees. Read the limits as carefully as the protections. Xrypt is a beta, unaudited release.

## Contents

- [Summary](#summary)
- [The vault](#the-vault)
- [Duress password and deniability](#duress-password-and-deniability)
- [Wrong passwords and auto-destroy](#wrong-passwords-and-auto-destroy)
- [The programs a seed is handed to](#the-programs-a-seed-is-handed-to)
- [The wallet backend](#the-wallet-backend)
- [Memory](#memory)
- [Files on disk](#files-on-disk)
- [Locking](#locking)
- [Downloads and releases](#downloads-and-releases)
- [Network and Tor](#network-and-tor)
- [Nodes](#nodes)
- [Price rates](#price-rates)
- [Check for updates](#check-for-updates)
- [Swapped and lookalike addresses](#swapped-and-lookalike-addresses)
- [Coin control](#coin-control)
- [Offline signing](#offline-signing)
- [Remember sync progress](#remember-sync-progress)
- [Secure wallet](#secure-wallet)
- [Seeds, passwords and exports](#seeds-passwords-and-exports)
- [Browser link](#browser-link)
- [Enhanced Security](#enhanced-security)
- [Before you trust it with real funds](#before-you-trust-it-with-real-funds)
- [Reporting a vulnerability](#reporting-a-vulnerability)

## Summary

| Area | Protected | Not protected |
|---|---|---|
| A copied vault file | Sealed with AES-256-GCM under an Argon2id key. | A weak password, guessed offline at Argon2id's cost. |
| Coercion | A duress password opens a decoy that looks like a real profile. | Copies of the vault taken at different times, a wipe flag read offline, and observation beyond the file. |
| The local wallet RPC | Loopback only, TLS under a certificate made for each session that the program pins, per-session credentials, and a port-ownership check before every call. | A program running as you, which can read the session's files while the backend starts. On macOS the check reads the system netstat, whose layout a future macOS could change; the program then refuses instead of guessing. |
| Download certificates | No revocation check is made, online or offline, and no missing certificate is fetched, so the TLS handshake for a download never leaves the chosen route (Tor or the user's proxy). What gets installed is decided by signatures: Tor and monero-wallet-rpc are installed only when their checksum list verifies with the publisher key built into Xrypt and the download matches the signed checksum. *Check for updates* connects under the same rule and downloads nothing. | A revoked but unexpired certificate is accepted. Whoever holds it can see or block a download, but cannot change what is installed without the publisher's signing key. For *Check for updates*, they can hide a newer version or name one that does not exist. |
| Memory | The vault key is sealed in RAM on Windows; on Linux and macOS the pool is locked in RAM but readable by a whole-process capture. Password fields avoid strings. | Seeds and keys of the open profile, and the memory of monero-wallet-rpc. |
| Disk | Every write of the vault, the sync cache and the wrong-password count overwrites the version it replaces, where the folder can be flushed. | Earlier versions of `settings.json` and the logs, SSD wear leveling, copy-on-write file systems and snapshots. |
| Network | Built-in Tor fails closed and isolates wallets. | What a node learns from the requests themselves. |
| Malware | Clipboard and lookalike checks, and Enhanced Security on Windows and, for memory alone, Linux. | A program running as you or as an administrator. |

**Where Xrypt comes from.** The only official source is https://github.com/Xrypt-Wallet/Xrypt-Wallet (releases at
`/releases`, and the Browser link in its `extension/` folder). The program shows that address in
Settings, under About, and it is fixed in the code, in both installers and in the Comments entry of the program's
version information, which PowerShell shows with `(Get-Item .\Xrypt.exe).VersionInfo.Comments`, so a setting or a
file cannot change it. A wallet built or repackaged by anyone else can hold code that sends your seed away,
and no check inside a copy can tell you it is honest, so download only from the address above, check the signature
on that release's `SHA256SUMS` (`SHA256SUMS.asc`, made with the Xrypt release key, see
[Where a release comes from](#where-a-release-comes-from)), and check the archive against `SHA256SUMS`.

## The vault

### Encryption at rest

The vault file is sealed with AES-256-GCM. The 256-bit key is derived from the password with Argon2id
(by default 256 MiB of memory, 4 iterations, 4 lanes), a memory-hard function that resists GPU and ASIC
guessing far better than PBKDF2 or bcrypt. Every slot has its own random 16-byte salt and 12-byte nonce.
GCM is authenticated, so tampering with the file is detected at unlock instead of silently producing
garbage.

### File layout

Format 2 uses 524,412 bytes for `wallets.dat`. A 20-byte header and two equal slots are followed by a 16-byte checksum.
Format 1 has the same layout without the checksum (524,396 bytes).

- **Header.** Four magic bytes (`8F A7 5B 63`, random values that name nothing), the format number (2), the
  slot count (2), a 16-bit check value over the rest of the header, and the Argon2id memory, iterations and lanes as
  little-endian 32-bit numbers.
- **Slots.** Each is a 16-byte salt, a 12-byte nonce, a 16-byte GCM tag and 256 KiB of ciphertext. The plaintext
  is the payload length, the payload (JSON) and random padding up to 256 KiB, so every slot has the same size
  whatever it holds. A slot nobody uses is random bytes of the same size.
- **Associated data.** Each new slot's GCM tag covers the prefix `BD 7B`, version 2, the one-byte slot index,
  the 16-byte salt and the three little-endian Argon2 parameters in header order. The old four-byte associated
  data (prefix, version 1, index) is accepted for legacy slots. Each slot upgrades when its own password opens it
  and a rewrite succeeds. Without a password nothing shows which slots have upgraded; with one, see [Limits](#limits).
- **Checksum.** The first 16 bytes of SHA-256 over the header and both slots detect accidental damage before
  password verification. A failed checksum does not advance the slowdown or auto-destroy counters.
- **Refused files.** A file with any other magic, format number, slot count or size, a header check value that
  does not match, or Argon2 settings out of range, is refused before any key is derived.

`wallets.cache` (see [Remember sync progress](#remember-sync-progress)) has a 12-byte header of its own, which
starts with four other random magic bytes (`6D 3B 97 C6`).

The checksum and header CRC are public. Someone who can write the file can recompute both, roll back a copy
or alter a salt so that even the correct password fails and counts toward auto-destroy. Legacy files have only
the header CRC. Damage to a legacy slot can still look like a wrong password before migration.

After a save, Xrypt writes the same bytes again as `wallets.dat.replaced-recovery`. The two files are equal, so
these two do not show which slot was used last. (In 1.0.9 the copy was one save older and did show it.) A dated copy that a
restore kept is an earlier vault, and one image of a folder that holds one does show which slots changed since (see
[Limits](#limits)).
Auto-destroy removes this copy with the other replaced copies. An unlock shreds and replaces the copy first and the vault
after it, in the same steps for every password, so after a duress wipe the folder shows the same files as after a normal
unlock, with times that came about in the same way, and no copy keeps the wiped profile. A whole vault is on the disk at
every step. A copy that cannot be refreshed because another program holds it open or the disk is full does not stop a
save: an older copy stays until the next save, and until then a person with both files can see which slots changed. A
password change removes the older copy first, so none is left with the old password. Independent backups remain
outside Xrypt's control. If the current vault is damaged, the unlock screen can offer the copy. Restoring requires a
valid password for that copy, uses the usual attempt limiter and can lose recent changes when the copy is an older
one. The damaged file is retained under a dated name, until you delete it, unless a wipe applies. If `wallets.dat` is
gone and the copy is there, the lock screen says so, and the password restores the copy. Settings then open only with
a password of the copy too. Setting up a new vault or restoring a backup instead first gives the copy a dated name,
also when it is damaged. A restore puts the copy in place and then goes on as an unlock does, so one with a duress
password that wipes shreds the copies first, and a restore that is stopped halfway completes at the next use of that
password. Both passwords leave a new recovery copy equal to the vault. When a restore cannot be written, the slot that
the password did not open is written again in place, in the copy and in the damaged file, and both keep their size and
modification time (the damaged file stays damaged). A password that wipes puts random bytes there, so a later attempt
cannot restore that profile, not even after a restart, which forgets the pending wipe. Any other password writes the
bytes that were there, so the time of the change does not tell the two apart. Xrypt refuses to force-open a damaged
file, and it offers the recovery copy only for a file that starts with the vault's magic bytes or is no vault at all:
a file of a newer vault format is never replaced.

An open wallet refuses to
save into a vault whose header or parameters changed under it, so such a change is never made permanent. A vault
is refused if Argon2 would use more than 1 GiB of memory or 8 GiB of total work across two slots and both
password forms. A password change is held to the same 8 GiB before its first derivation: it derives at most eight
keys (an unlock's four, the new password's three forms on the other slot, and the new key), so a vault whose settings
need more than 1 GiB of passes per key (the default 256 MiB and 4 passes is exactly that) cannot have its password
changed, and the change stops with a message without counting an attempt. Each slot uses its own salt.
Xrypt creates every vault with 256 MiB and 4 passes, and a save or a password change keeps the settings the
header holds, so a vault restored from a copy made with other settings keeps them. Creating a vault
never replaces a file that appeared while its keys were being derived.

### Password handling

Passwords are converted into a pinned buffer that can be zeroed, run through the key derivation, and the
derived key is used directly. Whether a password is right is decided only by whether the GCM tag verifies.
No stored password material is ever compared.

A password is taken in Unicode normalization form C, so the same visible password typed through another
input method (an accented letter typed as one character, or as a letter followed by a combining accent)
derives the same key, and the two fields of a new password match either way. Every check tries the
password exactly as typed first, so a vault whose key was derived from uncomposed text still opens. A
password that is set or changed is stored in the composed form.

A new password (at creation, or when a password is changed) may not hold an unpaired surrogate, a lone
half of a character that only some input methods can produce. Encoding turns every such half into the
same replacement character, so two different passwords would open the same slot. It is refused with a
message. A vault already keyed from such a password still opens with it, and its password can be changed.

### What a password opens

Each password opens a profile. A profile holds one or more wallets (from a seed, from keys, or watch-only),
an address book, and each wallet's subaddress labels, account names and transaction notes, with a record of
every payment it sent (the transaction key that proves it, who it paid, from which account and when). The wallet file
that also holds these is shredded at lock, and a transaction key cannot be computed again from the seed. A wallet keeps its
last 300 payments. Past that the oldest record is dropped, but never one whose broadcast was interrupted and
that still waits to be checked. The record is sealed before the payment is broadcast, and a payment the vault
cannot record (a full vault, a file that cannot be written) is not sent.

All of it is sealed together in that password's slot. Every slot is 256 KiB of encrypted data however much
it holds, so the file has the same size for one wallet or twenty, with or without contacts. A profile that
no longer fits is refused with a message, and nothing is written.

## Duress password and deniability

### What the file shows

The file always holds two slots of equal size. Without a correct password nobody can tell whether the
second slot is a decoy profile or random filler, which physical slot is the real one (the position is
chosen at random when the vault is created and then stays, since each slot's tag binds it to its position), or how
many wallets exist. An unlock does the same work for every slot.

### What the decoy shows

In the duress scenario the adversary holds a password, the duress one, and the device. The decoy therefore
has to be indistinguishable from the inside as well.

- Every slot decrypts to the same JSON shape (payload version 1: a list of wallets and contacts, with no
  real or decoy kind anywhere). Someone who decrypts the decoy with the duress password sees exactly what a
  vault with a single password looks like, once the decoy was opened after the last update (see [Limits](#limits)).
- Every operation is symmetric. Unlocking, adding, renaming or removing wallets, contacts, labels and
  notes, changing a wallet's node, and changing the password work the same way for either profile, with
  the same wording. An open profile re-seals only its own slot, with the key derived at unlock (no Argon2
  run per change), and the other slot is copied back byte for byte. Changing the password from inside an
  open wallet changes that profile's password only, whichever it is. A duress unlock does the same key
  derivation work as a normal one.
- Wipe-on-duress fires whenever the duress password opens the vault (an unlock, or a change of its
  password), then clears its own flag by re-sealing with the key already derived, which needs no extra key
  derivation. Its steps are those of a normal unlock, except where a restore kept dated copies (see Limits): their
  shred adds milliseconds against the seconds of Argon2, which a careful timing can measure. The vault then holds a
  single profile. A check that only asks whether a password belongs to the
  vault (in front of Settings, or to turn Enhanced Security off) opens nothing and writes nothing, in the
  same way for both passwords, so a duress password typed there does not wipe.
- The log records nothing that differs between the two profiles (no nodes, restore heights or send events).

### Wipe-on-duress cannot be undone

With wipe-on-duress on, any use of the duress password (an unlock, or a change of its password)
permanently destroys the real slot on that device. It also destroys the vault copies kept beside it
(Settings, Restore from backup), a temporary `wallets.dat.tmp` or `wallets.cache.tmp` that a write cut short left
behind, the version of the vault the wipe replaces (overwritten in place) and, at the next
lock that keeps sync progress or the next change of the decoy's password, the wiped profile's part of `wallets.cache`.

Out of its reach are exported backups stored elsewhere, a hard link you made of the vault (which keeps the
version it was made of), and earlier versions of the vault that copy-on-write file systems, SSDs or
snapshots keep (see [Secure deletion on SSDs](#secure-deletion-on-ssds)) or that software which did not
overwrite them left in free space. Only full-disk encryption covers those.

The vault file itself cannot be a link to a file elsewhere. The first write would put a file in the place of the link,
and the one it points to would keep both profiles, out of reach of a wipe. Xrypt does not open such a vault, with the
same message whatever the password, and nothing is written. To keep the vault on another drive, link the whole data
folder.

The copies Restore keeps are named `wallets.dat.replaced-<date and time>`, each under a name no file had
before, so a second restore in the same second, or one after a restore that was cut short, never replaces a
copy already kept. The wipe overwrites every one of them except a name that is the live vault itself, which
a cut-short restore can leave behind. That name is only removed.

The program never deletes such a copy by itself without a wipe or auto-destroy, since it can be the last one of an
earlier vault. Settings, Vault & backup, opened with a password of the vault, has **Delete kept copies** while there are
any. After a question it overwrites and deletes them, and leaves the vault and its recovery copy alone. A copy that is
also a hard link of yours in another place only loses its name in the data folder, and yours keeps its bytes.
It deletes nothing while the vault itself cannot be read.

The kept copies are shredded before the wiped vault is written. If the program is stopped in between, the wipe is still
due, and the next use of the duress password completes it. If it is stopped just after, before the version it replaced is
overwritten, that version stays as `wallets.dat.prev` until the next start, which overwrites it.

An unlock that is left behind, because the computer locked or Settings were opened while the password was being
checked, still finishes. Whatever comes next at the vault waits for it, so an older version of the file never takes the
place of a newer one, and nothing brings back a profile that a wipe destroyed.

A wipe that cannot be written at once (another program holds the vault, or the disk is full) still holds in the
running program: every later password test, also after a lock, treats the destroyed profile's password as wrong,
every later save writes the wipe again, and the program writes it as it closes. A kept copy that another program
holds open during the wipe (a backup tool reading it) is overwritten once it is free, at the next unlock attempt or
save, or as the program closes; a copy that a later restore keeps is left alone. A copy still held when the program closes
stays on the disk with the wiped profile in it, since the next run does not know about it. *Restore from backup* writes a
waiting wipe first, because it keeps the vault it replaces, and stops when it cannot; *Export backup* leaves the wiped
profile out of the file it makes. Nothing about a pending wipe is
written to disk, since that would show a duress unlock, so a program killed before the wipe is written leaves the
vault as it was.

If the real seed is not backed up elsewhere, the funds are gone. This is a feature and also a hazard. Never
use the duress password yourself.

### Limits

The design defeats inspection of the vault file, including by someone who holds the duress password. It
does not defeat an adversary who can watch the node (a remote node sees the wallet's sync requests and
broadcasts), correlate activity on the chain, capture RAM while the vault is unlocked, or find traces in the
operating system (recent-file lists, swap, crash dumps, file-system journals).

- **Copies of the vault taken at different times** show which slots changed. If both slots changed between
  two copies (both passwords were changed, for example), both are profiles in use. Hidden volumes share this
  limit. Many actions change a slot: adding or editing a wallet, contact, label or note, handing out a
  subaddress, changing a wallet's node, and even switching wallets, since the vault remembers the one used
  last. Every successful unlock also re-seals the opened slot (fresh nonce, no extra key derivation) and
  rewrites the vault, so a duress unlock, which must write to wipe, and a normal unlock leave the same trace
  on disk.
- **After an update, a slot stays in the form of the version that last opened it.** An unlock seals only the slot it
  opens, and nothing can seal the other one without its password. When an update changes what a slot looks like inside,
  someone with a single copy of the vault and the duress password can see that the decoy is still in the old form, and
  that the file was written since, so that another password is in use. Version 1.0.9 made such a change (format 2, see
  [File layout](#file-layout)), and 1.0.10 to 1.1.1 added a field to every slot. From 1.1.2 on, a slot keeps the
  fields it has when it is sealed again, and a new one is added only once it holds something. What you can do: after
  every update, open the vault once with each of its passwords. A duress password that wipes cannot be opened for that
  without the wipe, but its flag tells as much until it fires (see below).
- **A dated copy beside the vault** is such an earlier copy, in the same folder. Restoring a backup in Settings and
  restoring the recovery copy on the lock screen keep the vault or the damaged file they replace as
  `wallets.dat.replaced-<date and time>`. Whoever finds it beside the vault can see which slots changed since the
  restore, and once both passwords have been used, that both are in use. The damage is no protection, since it leaves
  most of the file readable. The restore says so, on the lock screen in the same words for every password. Delete the
  copies in Settings, Vault & backup once the restored vault opens.
- **What that rewrite leaves.** The write is silent and best-effort. When it fails (a locked file, a disk that fills
  up at that moment) the unlock still succeeds and the vault stays as it was, which differs from an unlock
  of the other profile on the same computer whose write succeeded. On read-only media or a full disk the
  wrong-password count cannot be written either, so no password is tried and the vault does not open there. Copy it to
  a disk that can be written. The file's modification time, a short-lived `wallets.dat.tmp`, `wallets.dat.prev` (the
  version replaced, overwritten before it is deleted when that is its only name, and only removed when the vault is
  hard-linked elsewhere), backup and sync-client activity, and file-system journals can show that an unlock happened.
  A duress unlock that wipes takes the steps of a normal one in the same order. Only dated copies that a restore kept
  make a difference: a wipe shreds the `wallets.dat.replaced-<date and time>` files as well, before it writes the
  vault. They stay gone, a file-system journal could show the shred, and it makes such an unlock slower, by
  milliseconds against the seconds the key derivation takes, so someone who times unlocks closely could tell it apart.
  A copy of the vault taken before and after an unlock still shows which slot changed, which is the opened one.
- **A folder that cannot be flushed.** On Linux and macOS a few file systems refuse to flush a folder. A save there keeps
  the version it replaced as `wallets.dat.prev`, since overwriting it before the save is on disk could cost both versions.
  That file stays for as long as the flush fails, not only until the next save. Beside the vault it shows which slots
  were used since, as a dated copy does, and the versions that later saves replace go to free space without being
  overwritten. The same holds for `wallets.cache` and `attempts.json`. The first save whose flush succeeds
  overwrites the waiting file, and a write that carries a duress wipe overwrites it, and the version it replaces, at once.
  Keep the data folder on the computer's own disk.
- **A wipe flag read before it fires.** With wipe-on-duress on, someone who decrypts the decoy offline,
  without the program ever opening it, can read `wipeOther: true` and infer that a second profile exists.
  The instruction has to be readable with the duress password. Once the program opens the decoy, the flag
  is consumed and gone, also when the wipe could only be written as the program closed. One case remains: when a restore of
  the recovery copy with the duress password cannot be written, the recovery copy keeps the flag until the next use of
  that password, which needs it to finish the wipe. Without wipe-on-duress the decoy is indistinguishable.
- **macOS.** The port-ownership check reads the system `netstat` (`/usr/sbin/netstat -anv -p tcp`) and the
  account of a process from `/bin/ps`, both fixed paths of programs Apple protects. If either is missing,
  fails, hangs for 5 s, or prints a layout the parser does not read, the answer is unknown and nothing is sent. A
  future macOS that changes the layout therefore stops wallets from opening until a release follows it; it
  never lets one through. The pid is read only from its place before the fixed fields that end a row, so a
  process name chosen by another account cannot move it. The program is not signed or notarized, so macOS refuses it
  until you allow it (see [RELEASE.md](RELEASE.md)).
- **The ring database** lives only for the session. Monero keeps it so that a coin offered to the network a second time
  goes out in the same ring. Without it the second ring is another one, and whoever saw both can tell the real coin: it
  is in both. That can happen when a payment is paid again in a later session after the network dropped it, after
  a chain reorganization or split, or when a node hides that a coin was spent. An ordinary scan must not add to that, so
  no payment is built before it has ended (see [Locking](#locking)).
- **Auto-destroy.** Whoever holds the duress password can turn auto-destroy on and set it off, which destroys
  both profiles (see [Wrong passwords and auto-destroy](#wrong-passwords-and-auto-destroy)).
- **Remember sync progress**, when turned on. A profile's part of `wallets.cache` shows how far its wallets had
  synced, and so roughly when its password was last used (see [Remember sync progress](#remember-sync-progress)).
- **The Browser link.** An address given to the browser carries its network (see
  [Browser link](#browser-link)).

Hidden-volume deniability in the manner of VeraCrypt is a much harder problem than this one. If your threat
model includes a state-level adversary with physical access, do not rely on this alone.

## Wrong passwords and auto-destroy

The program counts wrong passwords typed on the lock screen and on the screen that opens Settings from it
(one count for both), in `attempts.json` beside `settings.json`. The file holds no secret and no trace of
what was typed. Every try writes it, a correct one included, and each write overwrites the version it
replaces, as for the vault, so earlier versions (the time of each try, a destroy) are not left in free space
(the limits under [Secure deletion on SSDs](#secure-deletion-on-ssds) apply, and those of a folder that cannot be
flushed under [Limits](#limits)). In Settings opened from the lock
screen, the current password asked for a password change counts with the lock screen's wrong passwords.

- **Counted before checking.** The count is written before the password is checked, so stopping the
  program in the middle of a check still spends the try. If the count cannot be written, the password is
  not checked at all and the screen says "The vault could not be opened.". The same holds while an
  `attempts.json` that exists cannot be read (another program holds it, a read error, changed access rights):
  the file is left as it is and read again at the next try. A file that reads but is damaged counts as if the
  free tries were used up, and keeps a stricter slowdown and an auto-destroy count it can still read. A locked or damaged
  vault detected before key derivation does not cost an attempt. An error once the key derivation has begun (too little
  memory, for example) counts, with the right password too, because the program does not know yet whether it is right.
  After both slots were tried and one of them opened, a later error does not count. The same wrong password typed
  again on the lock screen counts again: the program keeps nothing of a refused password there, because a digest of it
  in memory would let whoever captures that memory test guesses far faster than Argon2id allows.
- **Slowdown.** Standard gives 3 free tries, then 5 s doubling up to 640 s, then 15 minutes each. Strict
  gives 2 free tries, then 30 s doubling up to an hour. Off means no wait. A correct password, decoy or
  real, does not clear the count. One wrong password is forgotten every 10 minutes after the wait it
  started, so someone who holds the decoy password cannot buy fresh guesses by unlocking in between.
- **A password change tests its new password, uncounted.** A new password that would also open the other slot is
  refused with "This vault cannot use that new password. Choose a different one.", in the same words for either
  profile. Only the current password counts. Someone who holds the duress password, with wipe-on-duress off, can
  therefore try candidates for the other password this way, a few key derivations each, with no slowdown and no
  auto-destroy. Counting the new password would let a few ordinary password changes reach a low auto-destroy
  count. The same person can copy `wallets.dat` and guess at the copy for less, which the count never covers
  either. A wipe that could not be written yet is applied before the test, so the test never answers for a wiped
  slot.
- **Where the count is applied.** The engine counts inside two of its own calls: a password change made while no
  profile is open, and a restore of the recovery copy. Every other password test (unlock, the Settings gate, a
  password asked again in an open wallet) is counted by the program around the engine's call, not inside it. A test
  lists every public engine method that takes a vault password, so a new one cannot be added without being placed
  in one group or the other. Other software that calls the uncounted engine methods directly gets no slowdown from
  them, as with a copy of the vault guessed at elsewhere.
- **Turning protection down waits 24 hours.** A milder slowdown, auto-destroy turned off, or a higher count
  is kept as a pending change that applies a day later and can be canceled. Turning protection up applies
  at once. A decoy holder therefore cannot simply switch it off first.
- **The lock screen says nothing about it.** It shows "Wrong password." and, during a wait, a grayed-out
  password box. There is no countdown, no count of tries left and no mention of a destroy.
- **Inside an open wallet**, a password asked again (seed, wallet info, removing a wallet, Settings) is
  slowed down the same way, counted in memory only, reset at lock, and never destroys anything. The same
  wrong password typed again there counts once: keyed digests of refused passwords are kept in memory only,
  never on disk, and zeroed on a correct password and at lock. Memory there already holds the open profile's
  seeds.
- **Auto-destroy** is off by default. After 5 to 100 wrong passwords (20 is suggested) the program destroys
  the vault. Turning it on, or lowering the count, takes a password of the vault and a confirmation: either
  password, the duress one included, since the program treats both profiles alike. Someone you gave the duress
  password can therefore set a count of 5 and then type 5 wrong passwords, which destroys the whole vault, both
  profiles, even with wipe-on-duress off. The count toward the destroy begins when auto-destroy is turned on. Wrong
  passwords from before go on slowing down the next tries and do not count toward it. Lowering the number leaves as many
  tries as it says, or fewer when fewer were left, so it never gives new guesses. In an `attempts.json` last written by
  1.1.1 or earlier all of them count, as they did there. It fires only on a wrong password that
  reaches the count, never on its own at start from a stored count. It overwrites and then deletes
  `wallets.dat`, the versions a write replaces, every Restore copy (`wallets.dat.replaced-*`), and `wallets.cache`
  with its temporary and previous files. A file under another name (a hard link you made) is only unlinked
  and keeps its bytes. Settings, logs and exports kept elsewhere are untouched, `attempts.json` is reset
  (count zero, auto-destroy off), and the limits under [Secure deletion on SSDs](#secure-deletion-on-ssds) apply. The program cannot tell which slot
  is the real one and cannot open the decoy without its password, so it destroys the whole vault and both
  profiles go. It is silent. The last guess looks like any other wrong password, and the program then shows
  Set up your vault, with auto-destroy off again for the new vault. A destroy cut short by a crash, or by a
  file another program holds open, is finished at the next start, and until then the lock screen stays
  grayed out and Settings cannot be opened. That takes a mark in `attempts.json`, written before the first file goes.
  A mark that cannot be written does not stop the destroy, but one that is then cut short is not finished by itself.
  Funds can be recovered only from the seed (and passphrase) or the keys of each wallet, or from an exported backup.
- **It is a hazard.** Anyone who can type at the lock screen (a child, a coworker, a script driving the
  window) can set it off. Keep the seeds on paper.

The count is a file beside the vault. Anyone with access to the data folder can edit or delete it, or
restore an older `attempts.json`, and moving the clock forward can shorten a wait. The 24-hour protection change requires both the UTC deadline and elapsed time while Xrypt is running. After a restart the remaining delay depends on the wall clock. Above
all, none of this slows down guessing at a copy of `wallets.dat` taken elsewhere (a backup, a cloud sync, a
removed drive, old blocks on an SSD). The program never runs there, and only the strength of the password
and the cost of Argon2id protect the copy. `attempts.json` moves with `wallets.dat`: when moving the vault
to another folder or computer, copy both, otherwise Slow down returns to Standard and auto-destroy to off.

## The programs a seed is handed to

### Who may choose them

Settings choose the monero-wallet-rpc each wallet's seed is handed to and the tor the wallet's traffic goes
through, so changing them takes a password once a vault exists. From the lock screen, Settings open only
after one of the vault's passwords (either one, with the same wording for both), and the check writes
nothing, so a duress password typed there does not wipe. While a wallet is open, choosing another
monero-wallet-rpc or tor takes the password that opened it. When monero-wallet-rpc is missing at startup
and a vault exists, *Browse for my copy in Settings* goes to Settings in the same way. Installing the verified release needs
no password.

Without this, anyone at the keyboard could open Settings from the lock screen, point monero-wallet-rpc at a
program of their own, and have the next unlock hand it the seed. The password stops a person using the
program. It does not stop a program running as you, which can edit `settings.json` directly (see
[Files on disk](#files-on-disk)).

### How they are started

The wallet backend is only ever started from a fully qualified path. A bare name in Settings
(`monero-wallet-rpc`) is looked up on `PATH`, and a relative path is refused. Handing a relative name to the
operating system would make it search the program's folder and then the current directory, so a file
planted wherever the program was started from could be run and handed the seed. Without a path in Settings, Xrypt uses the
copy it installed, then one on `PATH`. It does not use a `monero-wallet-rpc` that lies beside the program: the archive may
have been unpacked in a downloads folder, where a file of that name can be one you never chose.

### A program you brought is held to the file you chose

The in-app installers keep a hash list beside what they install (`install.json`). It covers every file in
the folder, so a file planted beside the program makes the check fail, and reinstalling removes it. That
list counts only for a program under the two folders the installers write to (`monero-cli` and `tor` in the
program's local data folder), and a link below them that leads out of the folder does not count either. An
`install.json` anywhere else is ignored, because it is not signed and whoever can write the folder could
have put it there. A program in those two folders whose `install.json` is missing is not started until it is
reinstalled from Settings. A download is checked the same way before it is first run, and a staging folder at least
an hour old, left by an install that crashed, is removed by the next install.

A copy of monero-wallet-rpc or tor that you brought is held to the file you chose instead. The program records its
SHA-256 when you save its path in Settings (or, for one found on `PATH` or saved without a hash, the first time it is
used), and starts it only while the file still has that hash. After updating it yourself, enter its full path in
Settings again and save with your password. When `settings.json` is lost, the hashes are lost with it, and such a copy
does not start until you have reviewed the settings. There is one exception. When the vault is missing as well and only
its recovery copy is left, Settings ask for the password of that vault, which you may not have. Your copy of
monero-wallet-rpc then starts without a recorded hash, as on a new install, so that you can make a new vault. As soon
as there is a vault again, the new one or the restored one, it waits for the review.

Such a copy is also refused from a folder, or from below a folder, that another account could change, and
from a network share. On Windows that means write, delete or take-ownership rights. Rights given to one packaged app (a long
`S-1-15-2-` or `S-1-15-3-` number of its own) do not count as another account: such an app runs as you, and Windows gives it
no more than your own account has. Rights given to all packaged apps at once do count. A folder created directly
under `C:\` is writable by every account, so keep the Monero tools in a folder of your own such as
`%LOCALAPPDATA%\monero`. A copy in such a folder (`C:\monero`, for example) is refused until you move it and
choose it again. On Linux and macOS every folder from the one holding the file up to the root must belong to
root or to you and must not be open to others. A sticky folder that root owns, such as `/tmp`, is accepted
above it but not as the folder holding the file. Group write is accepted only on something you own whose group
is your own private group (named after your account, with no other account in it in `/etc/group` or
`/etc/passwd`), and on Linux only when no access list (`setfacl`) stands behind the group bits. Access lists on
macOS are not read. On Linux and macOS a network share is a file system the runtime reports as one (NFS, SMB,
9p and the like); a FUSE mount such as sshfs may not be recognized.

A folder on the way that is a link (a symbolic link, or a junction on Windows) is checked where it leads,
together with every folder above that place, as well as along the path you typed. The link itself counts as
well. On Linux and macOS it must belong to root or to you, because whoever owns a link in a sticky folder such
as `/tmp` can remove it and create it again pointing anywhere. On Windows the access list of the junction or
link itself is read without following it. When the owner of a file or folder cannot be read (no `stat` in
`/usr/bin` or `/bin`), the location is refused instead of being taken as safe. On Windows the folders are walked
from the path as typed: a `subst` drive is checked from its own root, not from the folder it stands for, so keep
the tools off `subst` drives, and a folder that is a mounted volume is refused when its target cannot be read. The
Settings *Test* and *Save*
buttons make the same location check before anything runs the file you typed. A system tor found on `PATH` is
held to the same rules.

This stops another account on the computer from swapping the file. A program running as you can still edit
`settings.json`.

## The wallet backend

monero-wallet-rpc listens on `127.0.0.1` only, only while a wallet is open, and requires random HTTP Digest
credentials made for each session. They are passed through a private configuration file (`0600`, inside a
`0700` session folder) rather than on the command line, which other local users can read. The node address,
the proxy and the node's trust and TLS settings go into the same file, so only the port is visible there. The file is
shredded once the server is up, and its line is written from bytes made for it and then cleared, never built
as text in a buffer the runtime shares and reuses without clearing. With Enhanced Security on Linux the backend reads it
from memory instead, and no such file is written. This keeps web pages (cross-site POSTs,
DNS rebinding) and other local users from driving the open wallet. The session folder's `wallet` and `ringdb`
folders are created `0700` themselves, whatever the umask.

Digest authentication cannot authenticate the server, because monero sends no `rspauth`. The backend therefore
serves its RPC over TLS only (`--rpc-ssl enabled`, never the mode that also answers plain HTTP), with a P-256 key
and a self-signed certificate that the program makes for each session. The program's client accepts that one
certificate and no other, whatever its name, dates or chain, so a program that took the port cannot complete the
handshake and receives no request. Digest is still required on top. The key and the certificate are written to
the session folder like the credentials file (`0600`) and shredded with it once the server is up; the backend
keeps serving from its memory. Until then a program running as you can read them, as it can read the credentials
file, and such a program can do more than that already.

Before any seed is
sent, before each call after that (including the calls that restore a wallet's subaddresses and check its
keys), and before and after a new seed is generated, the program also checks that every listener that could answer
on that port belongs to the process it started and that the process is still running (Linux, Windows, macOS).

- A listener of another program on every address (`0.0.0.0`) beside the backend's own `127.0.0.1` listener is
  refused on all three systems. Windows lets another account bind the wildcard beside it, and the program does
  not rely on the more specific listener winning. Other software that holds the same port on all addresses
  therefore stops a launch on that port, and the launch tries another one.
- IPv6 listeners do count. One on `::ffff:127.0.0.1`, or a dual-stack one on `::`, also takes a connection
  to `127.0.0.1`.
- While the program waits for the backend to come up (before that check), it reads at most 64 KiB of an
  answer, and at most 256 MiB of any other answer, so whatever answers on the port cannot make the program
  read until memory runs out. Each of those waiting requests gives up after 5 seconds, so a listener that
  accepts and says nothing cannot hold the start for long.
- The waiting requests use a connection of their own, which is closed once the backend answers. Every request
  after the check goes over a connection made after it, while the backend holds the port, so a program that
  accepted a waiting request and then gave the port back receives nothing secret on that connection.
- The check is a snapshot of the listener tables. .NET sends a request body before its Digest answer, so
  without TLS a program that took the port between the check and a request would see that request. With the
  session certificate pinned, such a program fails the handshake before any request is sent. Seed requests are
  still checked right before they are sent.
- The check fails closed. If ownership cannot be confirmed (a system other than these three, an unreadable
  listener table, a program that is missing) nothing is sent.
- On macOS every listener on the port counts, including one on all addresses beside the backend's own. It reads
  one list of all accounts' sockets, so a listener of another account is seen.
- A port found taken that way (another backend starting at the same moment, as happens when several wallets
  open at unlock, or any other program) makes the launch try a new port, up to three in all. Whatever held
  the port has been sent nothing.

wallet-rpc's own log and ring database are kept in the same session folder, which is shredded at lock. The
log is kept to errors, because at its default level wallet-rpc writes a plain-text line for every output
received or spent (transaction id and amount), which would outlive a crash or a power cut until the next
start sweeps the folder.

On Windows the session folder gets an access list of its own (your account and SYSTEM only), so a temporary
folder shared with other accounts (`TEMP=C:\Temp`) does not expose the credentials file or the wallet files,
and the startup sweep shreds only a folder that is yours and that no other account can write to. With
Enhanced Security on, the child process is protected before anything else is done with it, but Windows cannot
protect a process from its very first instruction here, and a program that opens it in the few milliseconds
after it starts keeps that access.

With Enhanced Security on, on Linux, the backend is closed to every program of your account, this one included, so
the port check above cannot list its sockets. The session certificate proves the backend instead. Its key is never
written to a file: it goes through a pipe to the backend alone, after Xrypt has seen that the backend is closed and
that nobody traces it, so nothing else can complete a handshake on the port. The backend also answers only a client
with a certificate that Xrypt makes for the session and keeps in memory. The backend's program, its configuration and the
small helper that starts it are files in memory (`memfd`), sealed against any change before the first of them runs, and the
hash of the backend is checked on that sealed copy. No other program can put its own file in their place or edit the
configuration while the backend starts, and neither is ever in the session folder. If any of this fails, or Xrypt could
not close itself ([Enhanced Security on Linux](#enhanced-security-on-linux)), the wallet does not open. Xrypt never starts
an open backend instead, because another program could make the closed start fail on purpose.

## Memory

The following describes what a capture of the program's memory (a dump, a hibernation file, a cold-boot
image) can give. It was measured on Linux with the runtime's own dump of the program and a reader of each
monero-wallet-rpc's memory, through unlock, lock, a wrong password and the duress profile, after forced
garbage collections. What a lock, a sleep, a new vault and a hidden seed leave was measured without forcing one.

- **Encrypted in RAM.** The open profile's vault key (the slot key every save re-seals with) is kept sealed
  with AES-256-GCM under a key that is never stored. That key is the SHA-256 of a 1 MiB random pool, computed
  for each use and zeroed right after, so a capture that misses or damages part of the pool cannot rebuild
  it (VeraCrypt keeps its master keys the same way). On Windows the pool itself stays encrypted by the system
  between uses (`CryptProtectMemory`, same process). On every system the program asks for the pool's pages to be
  locked in RAM. The system can refuse (a small memlock limit on Linux, for example), and the pool then works as
  before but can be paged to disk, which the log says once. Linux and macOS have no call like
  `CryptProtectMemory`. There the pool lies in the clear in the program's memory, so a capture of
  the whole process can rebuild the key, and the seal only stops a capture that misses or damages part of the
  pool. The key is in the clear only during a save, a password change, or a read or write of `wallets.cache`
  (and the sync cache's own keys only then). Every unlock makes a new pool, the lock zeroes it, and nothing
  sealed under it opens again. Both profiles take the same path. The create screen keeps the two new passwords
  sealed the same way, in a pool of their own, while you compare the addresses of imported seeds, and zeroes
  that pool once they are used or the form is left.
- **Kept out of strings.** What is typed into a vault password field (unlock, create, Settings, the Settings
  gate, Manage) goes into pinned memory that is zeroed when the field is cleared, once the password is used,
  and at every lock. The field's own text holds only as many mask characters. The field builds no string of
  the password, Avalonia's editing buffer never holds it, and password fields keep no undo history. A string
  of it exists only while it is shown (Show password), when it is pasted (the clipboard's own copy) and when
  it is set through UI Automation. Before the field sees a key, though, the windowing layer hands it over as a
  one-character string (on Windows, one per typed character), and an input method passes its composition and
  its result as strings; those are left in freed memory like other freed text, one character or one
  composition at a time. On the create, add-wallet and Manage screens every masked field
  (a password, a passphrase, a key) has its own Show password eye, and a shown field is masked again when the
  focus leaves it and its eye (if its Paste menu was open then, once the menu closes), or when it goes out of sight (a closed sheet, another section or screen). Shown
  or not, it is never copied or cut out of the field, neither by a key nor by the field's menu, which offers
  only Paste. On Linux (X11), a selection made with the mouse in a shown field is collapsed when the button is
  released, so it never reaches the PRIMARY selection that other programs of the session can read. Measured on Linux, with a UI check that reads the process's own memory, a password typed into
  the unlock screen is in memory once, in the field's characters, and after the lock nowhere.
- **Wiped.** At lock the program wipes the vault key's pool, the password fields' characters, and the
  text-editing buffer behind the other fields that take a secret (a seed passphrase, a key). That buffer is
  also zeroed when such a field is cleared or leaves the screen. Once the key is gone, the lock overwrites the
  seeds, seed passphrases, private keys and file passwords of the profile where they lie. The same happens
  before a sleep is answered, to a wallet that is removed, to the seed of a secure wallet that closes, to a profile that a
  password change on the lock screen opened for a moment, and to what a new vault was made from. Requests to monero-wallet-rpc (the seed and
  the wallet file's password go to it at every unlock), its answers, and the JSON sealed in a slot are built
  and read in pinned buffers that the program owns and zeroes after use, never in the shared pools that the
  runtime hands back uncleared. That covers text JSON must escape (a seed passphrase with a quote, a label, a
  note), which is escaped in those buffers rather than in the runtime's pooled one, and the sync
  cache's fingerprint of each wallet, which is not built as one string. An answer from wallet-rpc is turned
  into text only for an error. Password bytes, and a slot's padded JSON, are pinned and zeroed as soon as
  they are used. Argon2id works in memory of the program's own that the runtime does not manage. All of it is
  zeroed before it goes back to the system: the hash of the password it starts from, the 256 MiB of blocks,
  and the last block, from which the key could be computed again. That also happens when a derivation fails part
  of the way, because the system refuses memory or a thread. While a key is being derived, that memory can be
  captured, and it is not locked in RAM. A pinned buffer
  that a future fault leaves undisposed is zeroed when the runtime collects it, rather than kept until its
  memory is reused.
- **On the way to wallet-rpc and back.** A seed, a private key of a wallet or a file password also passes through buffers of the
  runtime's HTTP client and of the system's TLS library, which the program cannot clear. Up to Xrypt 1.1.1 they kept it
  until something longer went the same way, and a private key that had been shown was still there after most locks. Now
  each such call has a connection of its own. Before that one closes, a call that does nothing and is longer in both
  directions goes over it and overwrites those buffers, and the shared array in which the answer was decrypted is
  cleared. In captures of the program on Linux, six locks each, the shown key was in the buffers after five locks
  before this change and after none with it, nor was it there while the wallet was open. It is not certain in every
  case. The runtime can move a buffer in those few milliseconds and leave the old place as it was, and a call that is
  cut off is not followed by another. The key that proves a single payment (its transaction key) goes the ordinary way
  and can stay in those buffers. Windows and macOS were not measured.
- **Not encrypted while a wallet is open.** The open profile's secrets (seeds, seed passphrases, keys, the
  wallets' file passwords) are ordinary strings in the program while it is unlocked, and the seed or keys are
  shown as text on Show seed and on Wallet info. The seed shown is the vault's own string, never asked of
  wallet-rpc again. The private keys of a seed wallet are not kept by the program: showing them reads them from
  wallet-rpc, so they exist as text while shown and until memory is reused after they are hidden.
  How a shown text is drawn leaves copies too (see *Drawn text*).
  Wallet info is behind the same password check and has the same rows for a decoy as for a real wallet.
  monero-wallet-rpc, a separate process, holds the open wallet's seed and private keys in its own memory for
  as long as the wallet is open, and the program cannot wipe or seal that. A capture of the unlocked
  program, or of wallet-rpc, gives the open profile's wallets.
- **Left in freed memory.** Text typed into an ordinary field exists as strings (the field's text, a new one
  per keystroke) that .NET cannot wipe. They stay in freed memory until it is reused, and a collection does
  not clear them. That applies to a seed, a seed passphrase or a key typed or pasted while creating or adding
  a wallet (they become strings in the wallet anyway), to a password while it is shown, and to the
  wallet-rpc login of the session, a string while it runs. To shorten that time, every key derivation (an
  unlock, a password check or change, a new vault) ends with the runtime returning to the system all the memory
  it can (a full, compacting collection that releases what is free), and so does every lock. The program's own
  buffers for keys and passwords live where they do not keep that collection from compacting the memory around
  them. Freed memory that lies between memory still in use can stay. The key derivation itself does not depend
  on this. On Linux, a unit test reads its own process's memory after a derivation without that collection and
  finds no copy of the password, the key or the last block. No such test runs on Windows or macOS, where the
  tests check that the working memory is zero when it is freed.
- **Drawn text.** To draw a text, the toolkit the program is built with (Avalonia) turns it into glyph numbers, which the
  font turns back into letters, in arrays from the shared pools of the runtime, and returns them uncleared. Up to
  Xrypt 1.1.1 a seed or a key that had been shown stayed in those pools after it was hidden and after the lock, and
  into a session of the other password. The program now clears these pools (glyph numbers, glyph outlines and
  widths) and the working buffer of the text shaper whenever a seed, a key or a password is hidden, a screen is left,
  the vault locks or the computer goes to sleep, once the screen has been drawn without the text. It takes the same steps
  whichever password opened the profile. Two kinds of copies are out of its reach and stay until their memory is
  reused: the arrays of earlier frames, which the runtime frees and does not clear, and the copies of the drawing
  library in its own native memory. In the captures made for this, the drawing library's memory still held a private
  key right after it was hidden, and in one of nine runs also after the lock and in the session of the other password.
  Only closing the program removes them for certain, so do that after you have looked at a seed or a key when someone
  else may get at the computer while it runs.
- **What it does not stop.** Code running inside the program's process can unseal whatever the program can.
  Memory paged to disk (swap, the page file) holds whatever was in it, apart from the pool when its pages are locked.
  A hibernation file is a copy of all memory in use, the pool included, because locked pages are kept out of swap
  only. The key is not in that file when the lock before the sleep has run (see [Locking](#locking)). Only full-disk
  encryption covers these files.
- **Crash dumps.** On Linux and macOS the program sets its core-file limit to zero as it starts, the hard limit
  included, so nothing can raise it again, and monero-wallet-rpc and tor inherit that limit. systemd-coredump
  honors the limit, but a crash handler that ignores it can still receive the memory of the program and of the
  backends. The program does not mark itself non-dumpable on Linux unless Enhanced Security is on: that leaves its
  files under `/proc` to root, and the desktop portal that GNOME and KDE use for file dialogs then refuses every
  dialog the program opens (see [Enhanced Security on Linux](#enhanced-security-on-linux)). If a
  crash still ends the program, it ends the backends first. On Windows nothing turns Windows Error Reporting
  off for the program: a crash queues a report with a small dump (thread stacks and memory near them), and where
  an administrator has turned on full local dumps (`LocalDumps`), a crash with a wallet open writes the whole of its
  memory, seeds included, to disk. Windows writes those whatever the program asks, so only that setting decides it.
- **The .NET diagnostics port.** Every .NET program opens one, private to your account (a named pipe on Windows,
  a socket in the temporary folder on Linux and macOS). Through it any program running as you can ask the runtime
  for a full dump of the process, or have a profiler library loaded into it, and the `DOTNET_` and `CORECLR_`
  profiler variables such a program can set for your account load one too. This holds on every system, not only on
  Windows, and on Linux it gets past the kernel's default rule that keeps programs of the same account from reading
  each other's memory: there too a program running as you can get a full dump of Xrypt, seeds included, through
  the port. `DOTNET_EnableDiagnostics=0` closes the port, but it cannot be set from inside the program (it has to
  be in the environment before the runtime starts). You can set it yourself, for your account, before starting
  Xrypt. The program sets it only with Enhanced Security on, on Linux, where it starts itself again with it. Until it
  has, a fraction of a second after the start, the port is open there too.

Locking is the defense for what the program holds. It stops the backends (their memory goes with them),
zeroes the vault key's pool, the password fields and the editing buffer, overwrites the secrets of the profile's
wallets, clears what was drawn, releases what memory it can, and leaves only what remains of the freed memory
described above, which ending the process releases. An
unlocked wallet on a compromised computer is compromised.

**A compromised operating system.** Keyloggers, malicious kernels, screen capture and attackers at the
hypervisor level defeat any user-space wallet. No program can protect a password typed into a computer that
is already owned. Other programs in your desktop session can also read what the program shows, through
screen capture or through accessibility interfaces for visible text such as seed words while they are
displayed. Masked password boxes are the exception. They accept input from assistive tools but never hand
their text out.

## Files on disk

### What is stored, and what is in plain text

Besides the encrypted vault, Xrypt writes three plaintext items under `%APPDATA%\Xrypt\` (`~/.config/Xrypt/` on
Linux, `~/Library/Application Support/Xrypt/` on macOS). `settings.json` holds the monero-wallet-rpc and tor
paths and the hashes they were chosen with, the default node and network, refresh and auto-lock intervals,
the Tor or proxy choice, the bridges of the built-in Tor (`TorBridgeMode`, and in `TorBridges` the lines you pasted,
as written), whether amounts are hidden, and the window size. `attempts.json` holds the
wrong-password count, the time of the last try and the slowdown and auto-destroy settings (see
[Wrong passwords and auto-destroy](#wrong-passwords-and-auto-destroy)). `logs/` holds high-level events and
error types. None contains a secret (no seeds, passwords, keys or RPC credentials) or anything that tells
one profile from the other, so they are not encrypted. Pasted bridge lines tell anyone who can read your files which
bridges you use; they are kept here because Tor starts before the vault is opened. A save of `settings.json` and the rotation of the logs
replace their files by name, which leaves earlier versions (earlier node, Tor or proxy choices) in free space
until it is reused; only the vault, `wallets.cache` and `attempts.json` overwrite the version they replace.

While a wallet is open, a private `xrypt_*` folder in the temporary directory holds wallet-rpc's restored
wallet, its log and its ring database. It is shredded at lock and swept at the next start after a crash. The
sweep ends a backend left behind and shreds the folder only when the program that made it is gone. Each
folder records that program's process and its start time, so another program using the same folder at the
same time (a copy in a second user session, another tool built on the library) is not mistaken for a
crash. On Linux the start is the kernel's own mark, which a change of the clock does not move. On Windows and macOS it is a
time, so a clock that is set at the wrong moment could still mislead the check.

A backend is left behind only where nothing ends it with the program. On Windows a kill-on-close job ends it,
and on Linux the kernel does when util-linux `setpriv` is present (`--pdeathsig SIGKILL`). On macOS, and on Linux
without `setpriv`, a crash, a force quit or a kill of Xrypt leaves monero-wallet-rpc running with the open
wallet's keys in its memory and still syncing over its route, until Xrypt is started again and the sweep ends
it. On macOS the backend gets no memory protection beyond what every process has (the program is not signed, so
there is no hardened runtime).

wallet-rpc saves a wallet file by writing a new copy and renaming it over the old one, at a restore, a save and a
close. The shredder at lock sees only the last copy, so earlier copies (encrypted under the wallet's random file
password, which only the vault holds) stay in the free space of the temporary folder's file system, and their
number and sizes can show how many wallets were opened and how large their histories are. On Linux the folder is
in `XDG_RUNTIME_DIR`, which is in memory; on Windows (`%TEMP%`), on macOS and on Linux without
`XDG_RUNTIME_DIR` it is on disk. A temporary folder on a RAM disk avoids this.

wallet-rpc and tor inherit no file or socket that .NET opens, since those are closed on exec. A descriptor that a
native library or the program that started Xrypt left open without that flag does reach them, which gives them
nothing they could not reach as your account anyway. With Enhanced Security on, on Linux, the backend inherits its sealed
program and configuration, and another program that Xrypt starts in the same moment (tor or a browser) can inherit them too.
It can then read the address of the node, the route and the login. The login is of no use without the certificate that Xrypt
keeps in memory.

While the program runs it holds `instance.lock`, an empty file in the data folder, open without sharing, so a second
copy started for the same account (from another terminal or session, or with `setsid`) hands over to the first
instead of running beside it. Two copies on one profile would each write their own over the other's, and a payment
record lost that way cannot be computed again. An open wallet also refuses to save over its slot when anything else
wrote that slot since, and says so. A lock file that cannot be opened in a data folder that can be written (it
belongs to another account, or has an access list of its own) counts as held: the program says so and does not
start (exit code 5), since running without the lock could let two copies write the same vault. A data folder this
account cannot write at all holds nothing the program could change, so it starts there without a lock.

A plain seed backup is plain text by design. Store it offline and delete any copy on disk. The program writes
it only where no other ordinary account on the computer can read it (an administrator or root always can): a file
that another account owns, or whose permissions cannot be made yours alone, is refused with a message and keeps
what it held. A file system that keeps no permissions at all, which is how a USB drive formatted FAT or exFAT shows
in the system's mount list, is accepted as it is, and a backup there is as private as the drive while it is plugged
in. A network share, or a mount that gives every file the same mode, is refused, and so is a file system whose type
cannot be read. The words are read only once the place is chosen: a save dialog that is still open when the vault
locks, the computer sleeps or the screen is left writes nothing when it closes, and the same holds for a history
export whose wallet left the screen meanwhile.

**Synced folders.** After the place is chosen and before a byte is written, the program asks whether it lies in a
folder that a cloud service keeps in sync, and if it does it asks a closable question that names the service:
*Choose another folder* (which Esc and the close button answer too), *Save encrypted instead* (a seed backup only) or
*Save here anyway*. Nothing is written until one is answered, and a screen that is left, a lock or a sleep while the
question is open answers *Choose another folder*. The history export asks the same, with a lighter text and without
the encrypted choice. The detection is a best effort and uses no network and keeps nothing: it reads the OneDrive
variables and the accounts under `HKCU\Software\Microsoft\OneDrive\Accounts`, Dropbox's `info.json`, `iCloudDrive`,
Box's folder and the mounted volume labeled "Google Drive" (Windows); `~/Library/Mobile Documents`,
`~/Library/CloudStorage/*` and, when iCloud keeps them, Desktop and Documents (macOS); Dropbox's `info.json`, the
`localPath` entries of the Nextcloud and ownCloud settings, the usual MEGA and Insync folders and the `fuse.rclone`
mounts of `/proc/self/mountinfo` (Linux), and it resolves links before it compares paths. What it does not see is not
caught: a service it does not know, a client whose settings are not readable as text (the folders that Google Drive
for desktop mirrors from other places are not read, only its mounted drive and `~/Google Drive`), a share mounted by
other means, and a folder synced by a tool that leaves no trace in these places. When it cannot tell, it says "not
synced" and never fails the save. The question is a safeguard against the habit of saving into Desktop or Documents,
not a promise about where a file ends up.

**Encrypted seed backup.** *Save encrypted backup* seals the backup text under a passphrase typed twice, with the
vault's own primitives: Argon2id at the vault's cost (256 MiB, 4 passes, 4 lanes) and AES-256-GCM, a fresh random salt
and nonce for every file. The 32-byte header (the format and its version, the network, the Argon2 cost and the salt)
is the associated data of the encryption, so a changed byte anywhere gives the same refusal as a wrong passphrase, and
the file names no wallet, address or word. The passphrase is held in pinned memory and zeroed when the sheet closes,
as the vault password is, and the words are read, sealed and written only once the place is chosen and the key is
derived. It is only as strong as the passphrase: the file can be copied and guessed at offline by anyone who gets it,
at Argon2id's cost, and the strength meter refuses the weakest passphrases as it does for the vault password. A seed
passphrase (the Monero seed offset) is still not part of the file. Nothing can recover a lost backup passphrase. The
layout is documented in [PUBLIC-API.md](PUBLIC-API.md#encrypted-seed-backup), so the file can be opened without the
program, and Add a wallet, *From an encrypted backup* restores from it: the same refusal for a wrong passphrase, a
changed byte and a file that is not one, an upper bound on the cost a file may ask for, and the words go into the
form for a typed seed, so the address check before anything is saved still applies.

A vault export is never written over the vault, under any of its names, or into the folder that holds it, where it
would be one copy reported as two. It is written in full and flushed under a temporary name beside the place you
chose, and only then takes that name, so an earlier backup there is replaced only by a complete one, and then
overwritten. The earlier backup waits under the chosen name plus `.prev` while that happens. A file that already has
that name is never touched: the export stops and says so. On Linux and macOS, when the folder cannot be flushed, the
earlier backup stays under that name until you delete it.

Other traces that show the program was used, none of them secret:

- The single-file program unpacks its native libraries at its first start, to `%TEMP%\.net\Xrypt\<hash>` on
  Windows and `~/.net/Xrypt/<hash>` on Linux and macOS, one folder per version. It stays after the program exits
  and after an uninstall, and its date shows when that version first ran.
- After a crash or a kill, the Browser link's socket (`xrypt-<tag>.sock` in `$XDG_RUNTIME_DIR` on Linux,
  `bridge.sock` in the data folder on macOS) stays until the next start with the same data folder removes it. The
  .NET runtime's own diagnostic socket (`dotnet-diagnostic-<pid>-<start>-socket`) and debugger pipes can stay in the
  temporary folder, naming the process id and its start time.
- The built-in Tor keeps its state in `tor-data` in the local data folder between runs.
- Uninstalling keeps `%APPDATA%\Xrypt` and `%LOCALAPPDATA%\Xrypt`. An uninstall for all users does not remove the
  per-user Browser link manifests and registry keys; Settings, Browser link, Disconnect (or
  `Xrypt.exe --remove-registrations`) before uninstalling removes them.

### When settings.json cannot be read

A file that is missing beside a vault (or beside the copy of one whose file is missing as well), that holds no valid JSON or the literal `null`, or that another program
holds open for longer than a few tries, is not read as "no choices", because the program cannot know whether
Tor or a proxy was chosen. It starts with defaults for what it could not read, sends nothing to a node on
another computer (the wallets stay waiting; a node on this computer is still reached, since that traffic never
leaves it), and keeps the choices that decide where traffic goes and what runs (Tor, the proxy, the
node, the programs and their hashes) as the file has them until you open Settings, check the choices and save.
One value of the wrong type (a quoted `"false"`) loses that value only. The notice and Settings name what was
lost, and a damaged file is kept next to the original as `settings.json.bad`; they name that copy only when there is
one. Settings then starts from the built-in Tor, the choice of a new install, when the file gave no route (missing,
unreadable or damaged, or the Tor or proxy value absent or of the wrong type), so a plain Save does not make a Tor or proxy user direct; a route the
file stated, Direct included, is shown as it was; that Save keeps the file as it was as `settings.json.bad` when there is none yet, since the
review screen shows defaults for what could not be read (the program hashes among them). A file that becomes
damaged while the program runs is kept as `settings.json.bad` before a save replaces it, and is not written over
when an earlier damaged copy is kept there already.

A SOCKS proxy in the file that is not an IP address and port (`127.0.0.1:9050`, `[::1]:9050`), such as a hand edit
or a host name kept from an older version, is treated the same way: Settings never saves one in another form, and
written as it is it would reach monero-wallet-rpc's options and the program's own connections. Nothing is sent to a
node on another computer, and nothing is downloaded, until the proxy is corrected in Settings and saved; the notice and
Settings say so, and Settings shows the proxy as the file has it.

The bridges are treated the same way, and more strictly: a pasted bridge line in the file that Xrypt would not accept
(it is dropped), a bridge choice it does not know, a bridge value of the wrong type, or a file it could not read at all
keeps the built-in Tor from starting, since without the bridges it would reach the Tor network directly. Until the
review a save writes nothing over the file's bridges. The review alone does not start Tor when no bridge choice is left
in the settings: a `BridgesUnknown` line in `settings.json` holds it back, over any number of restarts, until you choose
bridges, or *Not used*, under BRIDGES in the Tor panel. The lines of a damaged file are not read back; copy them from
`settings.json.bad`.

Meanwhile the program still saves what says nothing about routes or programs: the way back from Enhanced
Security (`--no-enhanced-security`), the browsers connected to the Browser link and the ones allowed or refused,
the window's size and position, and hidden balances. It writes them into what the file already says (a
missing or damaged file starts from nothing) and adds a `ReviewPending` line that keeps the next start closed
as well, until a save from Settings removes it. A file that still cannot be read when the program wants to
save is not written over at all, and the log says the change was not saved. If the program is updated
while a vault has no `settings.json` beside it (the program was never closed cleanly), remote nodes stay blocked
until Settings are opened and saved once.

### File permissions on Linux and macOS

The data folder is `0700`, and everything the program writes in it (vault, settings, logs, kept vault copies)
is `0600`, whatever the umask. The installed `monero-wallet-rpc`, `tor` and its libraries are `0700`, since the program
runs them. A folder above it that the program has to create inside your home folder (a
missing `~/.config` on a new account) is `0700` too, so another account cannot swap the data folder through it. An existing data folder is tightened at startup. A link is never followed to
change a mode, so a data folder that is a link to a folder of your own keeps the mode you gave that folder.
The files the program appends to (the logs) are opened without following a link at their name: with `O_NOFOLLOW` on
Linux and macOS, and on Windows by opening the name itself and refusing a symbolic link or a junction, so nothing
can swap a link in between a check and the open. A new log file is created exclusively, which also fails on a link.
Another kind of Windows reparse point, such as a cloud placeholder, and other Unix systems keep the earlier check
followed by the open.
Vault exports and history exports are also written `0600` when the save dialog returns a local path, and a seed
backup is written only through a local path, set to `0600` and read back. Without this, a umask of `022` (the
common default) would leave the vault and any seed backup readable by every account on the computer. On Windows the per-user profile access lists on `%APPDATA%` give the same
protection, and the program changes nothing there.

### Secure deletion on SSDs

The temporary-file shredder overwrites bytes before deleting, and every write of `wallets.dat`, `wallets.cache`
and `attempts.json` overwrites the version it replaces. On Linux and macOS that takes a file system with hard links. On a FAT or
exFAT drive, or a network share without them, the version replaced is left in free space. It also takes a folder that can
be flushed: while the flush fails, the first version replaced stays as a `.prev` file and later ones are left in free
space (see [Limits](#limits)).

The overwrite happens only when the replaced version has no other name. A copy of the vault made as a hard
link (`ln`, `cp -al`, `mklink /H`) is the same blocks under a second name, so it is left as it was and only
the program's own name for the replaced version is removed. Such a copy therefore still holds the version it
was made of after a save and after a duress wipe, like a backup exported elsewhere. Keep backups as real
copies (Settings, Export backup), and keep none you would not want found. Where the number of names cannot be
read (Linux or macOS with no `stat` in `/usr/bin` or `/bin`), the replaced version is overwritten through its
name, hard-linked copy included, because the duress wipe depends on that overwrite.

Two rarer cases leave the version a duress wipe replaces less than overwritten. On Windows, when another program
holds `wallets.dat.prev` open during the write that carries the wipe, the replaced version can only be unlinked, so
it stays in free space. On Linux and macOS, in a folder that cannot be flushed, the wipe's write overwrites the
replaced version before the new one is surely on disk, so a power cut at that moment can cost the vault.

On SSDs with wear leveling, on copy-on-write or journaling file systems, and in volume snapshots (Windows
shadow copies, backups), the original blocks may physically remain. Treat shredding as best-effort, not a
guarantee, and use full-disk encryption underneath the program for strong guarantees.

Every successful unlock rewrites the whole of `wallets.dat`, because a duress unlock must write, so a normal
one writes too and the two look alike on disk. On an SSD each unlock can therefore leave one more old copy of
the file in flash. Those copies hold the same two password-protected slots, so a guesser gains nothing from
having many, but the real slot's old ciphertext can survive a duress wipe there even though the file itself
then holds noise. What survives is exactly what a stolen copy of the file is, protected by Argon2id and the
password and by nothing else.

## Locking

By default the wallet locks when the system locks the session or goes to sleep, as well as after the idle time set in
Settings. On Windows a session lock is Win+L, a screen saver that locks or switching user. On Linux it is logind's `Lock`
signal for the session the program runs in, or a screen saver on the session bus (`org.freedesktop.ScreenSaver` or
`org.gnome.ScreenSaver`) becoming active, which counts even when the screen saver only blanks the screen and does not lock
it, because desktops lock in different ways and not every locker sends logind's signal. On macOS it is the
`com.apple.screenIsLocked` notification. A sleeping laptop keeps its memory powered, and locking stops the backends and
zeroes the vault's key first. If neither notice arrives, the idle time still counts the sleep, and once
it is over, input does not start it again. What counts as use is a key, a click, a mouse move or the wheel in Xrypt's
window, or in the file window Xrypt draws itself with Enhanced Security on Linux. Input in the system's own file window
does not reach Xrypt, so a wallet can lock behind one that stays open, and the file is then not written. A password still being checked on the lock screen at that moment opens nothing, and the
lock screen asks for it again.

None of the three systems waits for work a handler leaves for later once the computer is told to sleep. On sleep (and
hibernation) the program therefore ends every backend process it has running (the open wallets, wallets still
opening, and the short-lived ones that the add-wallet, create and restore screens start, which can hold a
seed, even with no vault open), writes the profile to the vault once more so that nothing done just before
sleep is lost (a subaddress handed out, a label), zeroes the vault's key, overwrites the secrets of the profile's
wallets and clears what was drawn, all before it answers the system. It does the same when a lock is still finishing
as the sleep comes.
Only then does it shred the session files. The last write gets about a second. If it has not finished by then,
the system is answered anyway. The key is zeroed the moment the write ends, and the vault file is replaced whole
or not at all, so a change that missed the write is lost rather than half written. On Windows the replacement is
two renames, and a stop between them leaves the new vault as `wallets.dat.tmp` with no `wallets.dat`; the next start
puts it in place before anything else. A subaddress handed out in
that last second could be handed out again after the next unlock, if its record was the one that missed.

A password being checked or changed does not hold that write up, because its key derivation runs outside the
vault's lock. The last step of a password change made with *Remember sync progress* on, which seals the kept sync
progress again under the new key (up to 128 MiB), and a lock that is storing sync progress no longer hold the vault's
key, but the keys of that file and the wallets' secrets until they are done. A sleep that comes then waits for them
within the same second, and is answered anyway.

A lock that comes while a payment is being broadcast takes the wallets off the screen at once, but waits up to
30 seconds for the broadcast to return before it stops the backends, so whether the payment went out is known
and written to the vault. A payment it could not settle is shown, to be checked, after the next unlock, with the
recipients and amounts the vault recorded for it. A Send max can need several transactions, which are all recorded
before the first is sent. When it is cut off, those that never reached wallet-rpc are taken out of the record again.
After a crash they stay in it, and are shown to be checked with the others. *I checked it* asks wallet-rpc once the
wallet is synced, and at a second press in any case. When History lists the payment as sent, it says so. Otherwise it
asks to be pressed a second time.

wallet-rpc looks through a node's waiting transactions once, during its scan, and takes a payment for spent only if it
knew the coins by then. After a scan from the restore height it can therefore still count the coins of a payment that
waits for its block, and offer them again. So once such a scan is done, the program has wallet-rpc open the wallet
again and read the waiting transactions with every coin known. The wallet shows Synced only after that. A wallet
resumed from kept sync progress does this only when a recorded payment is not listed as sent, or a transaction waits.
It asks the node for some of the last blocks a second time.

Until then, from the unlock on, Review, Send max and *Send now* wait and say how far the scan is. A scan that has not
reached the newest blocks counts coins that were spent in them. A payment from those coins could go out twice, and one
the node refuses would show it a second ring of a coin spent long ago (see the ring database under [Limits](#limits)).
A node that does not answer never ends the wait. A node that names a height up to nine blocks above the blocks it
hands out does not extend it, because a coin cannot be spent before ten blocks have passed. A payment signed offline
is not concerned: it is prepared only by a synced wallet.

The node may not know a payment that was sent: it dropped it, never got it, or hides it. Or wallet-rpc loses sight of
one when a chain reorganization replaces its block. Then its coins count as unspent. For about nine minutes after it sent
a payment, wallet-rpc counts on it all the same, and History shows it as *Sending*. After that, once the wallet is synced,
History shows such a payment from the record in the vault as *Not seen*, with its transaction ID, and for a week the
Send tab names it too, in a notice you can close. It may still arrive, so look the transaction ID up elsewhere before
paying again. This needs a record with a time, which payments sent with 1.1.1 or earlier do not have, and a restore
height that was not raised above the payment since. A watch-only wallet does not see what it spends, so its records are not
compared, and a secure wallet knows only the payments of the open session. A payment that is not compared, but that
wallet-rpc itself still lists and calls failed, is shown as *Not seen* too, with no notice.

The amount of a sent payment comes from the record in the vault, because wallet-rpc works it out from the coins it knew
when it first met the payment, which after a scan can be only some of them. A secure wallet has no such record of an
earlier session. There a payment that waited for its block at the opening can show too small an amount until the next
scan, and an impossible one is shown as unknown.

Sleep
does not wait, and the backends are ended first. The sync progress that *Remember sync progress* would have kept is
not saved for such a lock, and those wallets scan again from their restore height at the next unlock. A session
lock (Win+L) keeps the computer running, so it takes the full lock, sync progress included.

On Windows sleep is detected in two ways, the window's power message and a suspend and resume registration with Windows
(a computer in Modern Standby may not send the first). Whether every kind of Modern Standby hardware delivers
either one has not been measured, and the idle lock still applies if neither arrives. If Windows refuses a
registration, the program tries once more, then says so with a notice and in Settings, naming which one is
missing (the session lock or the sleep). The setting still works for the other one, and it is unavailable only
when Windows refuses both. It can be turned off in Settings, Security.

On Linux the program talks to D-Bus itself, over its own connections to the system bus (logind) and the session bus (the
screen savers), and no other process is started. It takes a delay inhibitor lock from logind at start
(`Inhibit("sleep", "Xrypt", "Lock the wallet before sleep", "delay")`), which makes logind wait after its
`PrepareForSleep(true)` signal until the lock is released, up to its `InhibitDelayMaxSec` (5 seconds by default). The
program releases the inhibitor lock only after the wallet is locked, and takes it again when the computer wakes. It waits
for its own work for 4 seconds at most, so a stuck lock never holds the computer awake past what logind allows. A signal
on the session bus is accepted from the screen saver services only (by name). Where a desktop leaves one of the two names
free, any program of the session can take it, but it can only make the wallet lock, which is the safe direction: a signal
that does not carry one yes or no is ignored. Where there is no system bus, no logind, or no session bus (a container, a
minimal desktop), the program says so with a notice and in Settings, naming which part does not work (the session lock, the
sleep, or the sleep delay lock), and the idle lock still applies. A connection to a bus can also end while the program runs,
when the bus restarts for example. The program notices that and connects again. Settings say so at once, and a notice does
when it takes longer than 5 seconds. When a connection comes back after such a notice and ends again within a minute, the
next notice comes after a minute without one. A lock or a sleep announced while there is no connection is missed.
A session started by a service or a cron job is in no login session, so logind's `Lock` is not followed there, and the
screen saver watch and the sleep watch still are.

On macOS the program asks the Objective-C runtime for the two notification centers directly, with no package. The
screen-locked notification comes from the distributed notification center. Sleep comes from the workspace notification
center before the system sleeps, and the system waits for the handler to return, so the handler finishes the same
work as above first. The observers are added on the main thread and last as long as the program does. If the runtime
refuses an observer, the program says which part does not work, as on the other systems. Only the idle time applies on
a system the program has no such part for.

## Downloads and releases

### The monero-wallet-rpc installer

Bringing your own monero-wallet-rpc, downloaded and verified yourself, remains the recommendation, because then
you, not this program, decide what to trust. For everyone else, *Download & install* (on the startup screen and
in Settings) does what a careful person does by hand, and installs nothing unless every step succeeds.

1. It fetches `https://www.getmonero.org/downloads/hashes.txt` and checks its OpenPGP signature against
   binaryFate's key, which ships inside the program (Monero's own `utils/gpg_keys/binaryfate.asc`) and is
   accepted only for the pinned fingerprints `81AC 591F E9C4 B65C 5806 AFC3 F0AF 4D46 2A0B DF92` (primary
   key) and `AD56 4CDA 8F16 65AC E78B 5DFD 2593 838E ABB1 F655` (signing subkey). The verifier is
   deliberately narrow (version 4 RSA, canonical-text signatures, SHA-256 and SHA-512) and refuses anything
   else, including text outside the signed block.
2. It downloads the official CLI archive for this computer from `downloads.getmonero.org` and requires its
   SHA-256 to be the signed one.
3. It extracts only `monero-wallet-rpc`, runs it once with `--version` (after the checks, never before), and
   installs it in your user profile (`%LOCALAPPDATA%\Xrypt\monero-cli` on Windows,
   `~/.local/share/Xrypt/monero-cli` on Linux). It replaces an older copy, but never a newer one already on
   disk, and never installs a release older than the built-in minimum (`WalletRpcInstaller.MinimumVersion`).
   The signature must carry a creation time. One dated more than a day ahead of this computer's clock, before
   its key was made, or past its own or its key's expiry is refused.
4. The install folder keeps `verified-release.json`: the highest version and the newest signature time that a
   verified list has shown on this computer. A validly signed list that is older on either count is refused as a
   possible replay, also when the newer install is gone. A record that cannot be read stops the install and says
   which file to delete. The record is not signed. A program running as you can edit or delete it, and such a
   program can already change what is installed.
5. The extracted binary is hashed through a handle that stays open through the trial run, and `install.json`
   records that hash. On Windows the open handle keeps other programs from writing, renaming or deleting the file
   in between. Linux and macOS do not enforce that, so there the hash is taken just before the run. On every system
   the file is hashed again after it is moved into place, and a file that changed is removed and nothing is
   installed.

This trusts the copy of binaryFate's key in the Xrypt release you are running (check that release against its
`SHA256SUMS`) and that key itself. A build signed with it is accepted, and one that is not signed with it is
refused. getmonero.org sees your IP address unless the built-in Tor is on or your own SOCKS proxy is set in
Settings, in which case the download goes through it.

When the pinned key's signature checks out but this computer's clock puts it outside its validity, the message
says what the clock says and what to do. A co-signature in a format Xrypt does not read is passed over when the
pinned key's signature verifies. An install in a folder another account can change is refused with what to do:
make that folder changeable by you alone, or reinstall from Settings.

### The Tor installer

*Download & install* in the Tor panel (Settings, Network & privacy, with "Built-in Tor" chosen) works like the
monero-wallet-rpc installer and installs nothing unless every step succeeds.

1. It asks Tor Project's update channel (`aus1.torproject.org`) which Tor Browser release is current. That
   answer is not signed, so it is used only to pick a folder. It must be a plain version number (ASCII
   digits and dots only), not older than the built-in minimum (`TorInstaller.MinimumVersion`, 15.0), not older than
   a Tor already installed, and not older than the newest release whose checksum list verified on this computer
   before (`verified-release.json` in the install folder, as for monero-wallet-rpc, with the same limit). Once the
   list of step 2 verifies, its signature time is compared with that record too, and an older one is refused.
2. It fetches that release's `sha256sums-signed-build.txt` and its detached signature from
   `dist.torproject.org`, and checks the signature against the Tor Browser Developers key, which ships inside
   the program (exported unchanged from Tor Project's own WKD). Only the current signing subkey
   `022D A248 432D 2A0E 0F54 E65E 316C 1FAC D62D 07D9` is trusted, not the primary key
   `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290` (certification only) and not older subkeys. The unit
   tests verify a real published list and signature with this key. When Tor Project rotates to a new subkey
   (this one expires on 2028-11-28), installs fail with "no valid signature" until an update of Xrypt pins the
   new one. Refusing is the safe failure.
3. It downloads the Tor Expert Bundle for this computer and requires its SHA-256 to be the signed one. The file
   names in the signed list carry the version, so a list from another release cannot vouch for this download.
4. It unpacks only what tor needs (the binary, its libraries on Linux and macOS, and the GeoIP files) and the
   bridge transport: `tor/pluggable_transports/lyrebird` (`lyrebird.exe` on Windows) and that folder's
   `pt_config.json`, nothing else from it (not `conjure-client`). Entry names are compared exactly, and no path from
   inside the archive decides where a file is written. It runs tor once with `--version` and lyrebird with
   `-version`, which must answer with its version line. Every file is hashed before those runs.
   On Windows only, tor and lyrebird are also held open through the runs, as the monero-wallet-rpc binary is, so they
   cannot be overwritten meanwhile; on Linux and macOS the share mode holds nothing. The libraries beside tor are
   hashed before the run but never held, on any system. After the move every file is hashed again, and a change
   (a library swapped during the run, or tor itself on Linux and macOS) removes them and installs nothing. It installs
   them in your user profile
   (`%LOCALAPPDATA%\Xrypt\tor` on Windows, `~/.local/share/Xrypt/tor` on Linux), with lyrebird and its
   `pt_config.json` in a `pluggable_transports` folder beside tor, restricted to your account.
5. Its `install.json` records the SHA-256 of every file, lyrebird and `pt_config.json` included (`transports`).
   Before every start, automatic restarts included, tor and every recorded file are hashed again, and the folder may
   hold nothing else: an extra file, a folder inside `pluggable_transports`, a link in place of the folder or of a
   file, or a `pluggable_transports` folder that `install.json` does not record stops the start. lyrebird must sit
   where no other account can change it, like tor. The built-in bridges are read from the `pt_config.json` that was
   recorded, hashed as it is read. As for tor itself, the files are hashed and then used, and the safe location is
   what protects them in between.

A Tor installed by Xrypt 1.0.6 or earlier has no transports recorded. It keeps working without bridges, and
Download & install replaces it with the same release and its transports (Tor has to be stopped first where Windows
holds the folder in use).

Tor cannot download itself, so this download goes directly to torproject.org (or through your own SOCKS proxy,
if one is set instead). Tor Project and anyone watching the connection can see that this computer downloaded
Tor. Bridges do not carry this download. Settings can also point at a tor you installed yourself; such a tor can use
bridges without a transport only, since Xrypt has nothing to verify a transport program next to it against.

### Where a release comes from

The release workflow builds only from a commit on the default branch, with the one .NET SDK that `global.json`
names, and holds the runtime and apphost packs it embeds to the hashes committed in
`tools/runtime-packs.sha512`, which no lock file can describe. The pack check hashes each downloaded package
itself, and NuGet's checksum beside it must agree. The SDK brings its own copy of the apphost pack for the system it
runs on, which is where the start of that system's executable comes from, so its host stubs (singlefilehost and
apphost) must equal the same files in the pinned package. The pack's other files never reach a published program,
so they are not compared. A publish restore may add nothing to the lock files beyond the
single-file analyzer tasks. The Linux, macOS and Windows archives are built in an SDK image named by its digest and can
be rebuilt from their tag and compared, and so can the installers made from the Windows one
([RELEASE.md](RELEASE.md#reproducible-archives-and-installers)). The files a release carries have a build attestation when GitHub can store one for the
repository (the release notes say so): `gh attestation verify <file> --repo <owner>/<repo>` says which workflow,
commit and run made a file, which a `SHA256SUMS` made in the same run cannot. The binaries and installers
themselves are unsigned; the list of their checksums is signed, as below. The Linux and macOS archives are packed
with root as the owner, so extracting them with `sudo` gives no local account the program.

**The signed checksum list.** `SHA256SUMS` holds the SHA-256 of every file a release carries, and `SHA256SUMS.asc`
beside it is a detached OpenPGP signature of that list, made with the Xrypt release key, so a good signature covers
every file in the list. It says that whoever holds the key signed that list, not that the code is free of bugs. The
build attestation is a separate proof: it says which workflow, commit and run built a file, and the signature says that
the key's holder vouched for the list. The key's fingerprint:

<!-- release-key:fingerprint -->
`DAC9 500A 34EC 7965 EBB4 7103 8793 4873 8A34 0FFE`
<!-- /release-key:fingerprint -->

The maintainer makes the key and keeps it on their own computer, under a passphrase, with an offline backup. It is
never on GitHub, in CI or in the repository, which holds only the public key (`release-key/xrypt-releases.asc`) and
its fingerprint (`release-key/FINGERPRINT`). The program does not embed the key and the archives do not carry it, but
the README.md and SECURITY.md in every archive print the fingerprint, so a copy of an older release can confirm a new
one. The release workflow never signs. It refuses to draft a release while no key is published, the maintainer signs
the draft's `SHA256SUMS` and adds the signature before publishing. A manual run of the workflow with `check_draft`
checks the draft's signature against the pinned key before Publish is pressed and fails when it is missing or wrong
(the rule is in [RELEASE.md](RELEASE.md#signing-the-checksums)). When publishing creates the tag, the run that this
starts checks the published signature the same way and fails loudly. For a release that was started by pushing its tag
nothing starts by itself, and the maintainer runs the tag's run again. That last check cannot
undo a publish. [README.md](README.md#verify-a-download) shows how to check a download yourself.

## Network and Tor

### Built-in Tor

With "Built-in Tor" chosen, Xrypt runs its own `tor` as a child process. It is a client only (no relay, no
control port), listening as a SOCKS proxy on a random loopback port, with its own data directory
(`%LOCALAPPDATA%\Xrypt\tor-data` on Windows, `~/.local/share/Xrypt/tor-data` on Linux, kept between runs so it
does not fetch the whole consensus at every start), and every system torrc is ignored. It starts with the
program, is tied to the program's lifetime (a kill-on-close job object on Windows, and Tor's own
`__OwningControllerProcess` everywhere), and stops when the program exits.

A new install (no settings file and no vault) starts with "Built-in Tor" chosen. The first-run screens offer
Direct as the other choice and save the choice at once. They also show the bridges until Tor is connected, before the
install too, so that Tor need not connect without them even once. The exception is a tor that is already on this
computer (on `PATH`): with Built-in Tor as the choice of a new install it starts with the program, before any bridges can
be chosen. Where a connection to Tor itself must not be seen, take that tor off `PATH` before the first start, or keep
the computer offline until the bridges are chosen. An existing settings file is never changed, and one
that does not state a route reads as Direct. The route is offered only while there is no vault, nor a copy of one
whose file is missing. After that it changes in Settings, behind the password. On a new install the startup setup
card and Set up your vault also offer the Tor installer, and say that this one download goes directly to
torproject.org, since Tor cannot download itself.

What goes through it is each wallet backend's node traffic (`monero-wallet-rpc --proxy`), the program's own
node checks (sync height, node tests) and the monero-wallet-rpc download. It fails closed. While Tor is chosen
but not connected, wallets wait ("Tor is connecting"), node checks are skipped, and nothing falls back to a
direct connection. monero-wallet-rpc looks up any address it cannot read as a name (OpenAlias), beside the proxy and even
when it is offline. Xrypt therefore has it check each address first, in a call that looks nothing up, and refuses what is not
an address of the wallet's network before a payment or a signature check. A wallet started through Tor keeps that route until it is opened again, and if Tor stops,
its traffic stops with it. What the program itself has under way when another route is saved (the
monero-wallet-rpc download, *Check for updates*, a price request) ends then, connections still being made included, and
does not go on by the route it began with; the download of Tor ends only when its own route changes. The same holds the
other way: a wallet started directly stays direct after Tor or a
proxy is chosen in Settings, and the program's node checks for it stop rather than go out directly, until it is
opened again. Saving such a change while wallets are open says so; lock and unlock to move them.

Between Tor's runs (stopped, switched off, restarting, crashed) the program listens on Tor's ports itself and
closes every connection at once, so no other program on this computer can take a port and receive a wallet's
node traffic, and the program's own node checks wait for Tor as the backend does. Two moments remain: right
after tor exits, before the program holds its ports, and the hand-over of the ports to a new tor during a
restart, where a program that binds a port first also makes Tor fail to start. The ports are given up only once
the new tor is checked and its files are written, right before it starts. If the program then finds a
program of another account on this computer listening on one of the ports, or one whose account it cannot read
twice in a row (on macOS when `netstat` cannot be read or prints a layout the program does not read, for example), it locks the open profile when a
wallet sends through Tor. A port it could not hold is tried again each time it guards the ports. Its backend stops, and the next unlock starts the wallets through Tor again once Tor
runs.

With bridges chosen (Settings, Network & privacy, or the first-run setup card), the bridges are resolved again at
every start: the built-in ones from the installed `pt_config.json`, pasted ones checked again. Each must be a transport
Xrypt carries (obfs4, webtunnel, meek_lite or snowflake, all served by lyrebird) or none, an IP address and port, an
optional fingerprint and key=value options, in visible ASCII without quotes, backslashes, `#` or backticks, so a line
cannot add an option, a line or a comment to tor's configuration. They are written to a torrc in the data folder,
readable by your account only and rewritten at every start (empty without bridges), which tor reads with `-f`; they
never go on the command line, where another account could read them. tor splits a `ClientTransportPlugin ... exec`
line on spaces and has no quoting, so lyrebird is named by a path relative to tor's own folder
(`./pluggable_transports/lyrebird`, `pluggable_transports\lyrebird.exe` on Windows) and tor runs in that folder while a
transport is in use; an absolute path under a profile folder with a space would not start. Through bridges Tor gets 5
minutes to connect instead of 3. Nothing falls back: bridges that cannot be served (transports missing or changed, a
type the bundle lacks, a tor of your own with a transport) stop the start with the reason, a choice in the panel that
is not saved yet holds Tor back while the panel is on screen (*Save changes* takes it along), and a Tor that does not
connect through them fails as any Tor that does not connect, with wallets waiting. Every line of tor's output the
program keeps for a message has bridge addresses, fingerprints, URLs and `cert=` and similar values replaced by
`[bridge]`, because tor's `SafeLogging` leaves the address in some lines; the log records only error types.

The wallet screen says which route a wallet uses (TOR, PROXY, DIRECT or LOCAL NODE). Changing a wallet's node
(Manage) keeps that true. A node reached the other way (a remote node for a wallet opened on a node on this
computer, which has no proxy, or the reverse) restarts the wallet's backend for it instead of switching it
live, where monero-wallet-rpc would reach the remote node directly and the program's own node checks would too.

With *No connection* chosen in Settings, Xrypt contacts nothing: no node (one on this computer included), no download, no
price rate, no update check, and Tor is not started. Every wallet backend starts with monero-wallet-rpc's `offline`
option and no node address. A wallet that is already open keeps its connection until the lock, and saving the choice says
so. A wallet that is just opening when the choice is saved may still connect, until the lock. An open wallet makes no other
connection: it moves to no other node, by hand or by itself, and asks no backup node. A download, a check for updates or a
price request under way ends.
If a save of Settings fails, Xrypt goes on as `settings.json` says, with every choice and not only this one, and a review of the settings that was open stays open. The choice is the same for every password. If only its value in `settings.json` cannot be read, Xrypt stays offline.
If the whole file cannot be read, the rules in [When settings.json cannot be read](#when-settingsjson-cannot-be-read)
apply, and a node on this computer can be reached. *No connection* does not stop other programs from using the network.

### What never goes through Tor

The seed, the private keys and the wallet file's password reach monero-wallet-rpc over `127.0.0.1` only. The
node gets what any Monero wallet asks a node for: blocks, outputs to mix with, and the transactions the wallet
sends. The integration tests check this byte for byte. A stand-in proxy keeps everything that crosses it while
a seed is made, a wallet restored and synced, and a payment sent, and the test fails if any three seed words in
a row, either private key (as text or as bytes) or the wallet file's password appear in it, or if any
connection goes anywhere but the wallet's node. A node given by name (an `.onion` address, for example) is
handed to Tor to resolve and never resolved on this computer, so the local DNS server does not learn which
node is used. Without a route that carries such a name nothing is asked at all: an `.onion` node is refused with *Direct*, and
an `.i2p` node with *Direct* and the built-in Tor. With your own SOCKS proxy both are passed on, and what the proxy does with
the name is up to it. The same tests check that monero-wallet-rpc and the program's own node checks both pass the name
on.

Two exceptions are deliberate. A node on this computer (`127.0.0.1`, `localhost`) is reached directly, because
Tor refuses loopback destinations and that traffic never leaves the computer. The same holds with your own
SOCKS proxy. The Tor download itself is the other exception, as described above. The node *Test* button in
Settings takes the route of the choices on screen by the same rule, and tests nothing while your own proxy is
chosen and none is typed. It does not start Tor while the bridge panel holds a choice that is not saved.

### Each wallet on circuits of its own

The built-in Tor listens on eight more SOCKS ports, and each wallet that opens takes the next one in turn, for
its backend and for the program's checks of its node. Tor never puts streams that arrived on different ports on
one circuit, so up to eight wallets open at once reach their nodes from different Tor exits (or different paths
to an `.onion` node), and a wallet opened again (after a lock, or under the other password) takes the next port
in turn and new circuits. The turn goes round the eight ports, so a wallet can get the port it had before: with
eight wallets opened in the same order, each gets its own port again at every unlock, and Tor may reuse a circuit
on that port for up to ten minutes. *Test* in Manage, and the checks of a node that is not yet the wallet's (a
backup being added), use Tor's shared port, where Tor separates streams only by destination, so two wallets
testing one node can share a circuit. The program's own checks of each node come at intervals that vary by up to a quarter either
way, so wallets opened together do not ask in step. Your own SOCKS proxy is one port, so wallets behind it can
share circuits. It is given as an IP address and a port, and it has to speak SOCKS4a, because monero-wallet-rpc
takes no host name there and speaks no other version; the program's own checks of a node use SOCKS4a too, so a
proxy that passes *Test* also carries the wallets.

### What Tor does not hide

The node still sees which blocks the wallet asks for and the transactions it broadcasts, though not the IP
address. monero-wallet-rpc's own sync runs every 20 seconds, as in every Monero wallet, so wallets unlocked
together on one node can still be linked by when they start. Tor's presence (the install and its data folder)
is visible on this computer.

Bridges hide from your network that you use Tor, not from the bridge, which sees your IP address as a first relay
would. They change nothing a node learns. Snowflake and meek also connect outward through their own broker or front
(a content delivery network), which is Tor's design. The built-in bridges are published by Tor Project, so a network
that blocks Tor may know and block them too; bridges from Tor Project's bridge page or email are less known. Pasted
bridges are plain text in `settings.json`, readable by anyone who can read your files, as is the torrc in the data
folder until the next start of Tor rewrites it, even after you stop using them.

### Several wallets on one remote node

Each open wallet runs its own monero-wallet-rpc and syncs on its own (the one on screen every few seconds, the
others once a minute). A node you do not run sees all of them asking from the same IP address at the same
times and can reasonably guess that they belong to one person. If your wallets must not be linked, use your own
node, or route the connection over Tor (the built-in Tor, or your own SOCKS proxy, in Settings). The built-in
Tor gives each wallet circuits of its own. Wallets start syncing only once they are opened after an unlock.

## Nodes

### Choosing a node

A remote or public node can see which blocks the wallet asks about and the timing and origin of its broadcast
transactions. For the most privacy, run your own `monerod`, or route the node connection over Tor (the built-in
Tor or your own SOCKS proxy). Otherwise Xrypt passes the node address straight to `monero-wallet-rpc`.

### Whose node a node on this computer is

A node on this computer counts as your own only when every program listening on its port (on a loopback address
or on all addresses) runs under your account (Linux, Windows, macOS). Only your own node is wallet-rpc's trusted node, at launch and after a node switch, is offered
*Check spent outputs again* (which hands the node every key image of the wallet), and is taken as your private test
chain when it says it is one (a Regtest label, and wallet-rpc's fork check off). Another account on this
computer can listen on a node's port while your monerod is not running and answer in its place, and without
this check such a listener would get all three. Left to itself, wallet-rpc trusts any node on a loopback
address, so it is told `untrusted-daemon=1` for every node that is not your own (in its private config file,
with the node address, not on the command line). The trust is decided
then and is not checked again while the wallet stays open: if your monerod stops and another account takes its
port, wallet-rpc keeps treating that node as trusted until the next node switch or unlock. *Check spent outputs
again* is still checked at the moment it runs, and it asks for more: every process listening on the node's port
must run one program file named `monerod` (`monerod.exe` on Windows), so a development server or another tool of
your own account on that port does not receive the key images. Only the file's name is compared. A program of your
account that is named `monerod` passes, and such a program can already read the wallet's session. A node another account runs (a monerod system service, for example) is still
reached directly, and is treated like a remote node for these purposes.

### One reading of a node address

The address goes to monero-wallet-rpc as typed, and its parser takes as the host whatever follows `://` up to
the first `:` or `/`, while the program decides by the URI rules whether a node is on this computer (direct,
trusted, offered *Check spent outputs again*). Without a shared reading,
`http://node.example:18081@127.0.0.1:18081` would be a local node to the program and `node.example` to
wallet-rpc, which means no Tor and a remote node trusted with every key image. An address is therefore refused
unless both read the same host. It may hold no user name or `@`, backslash, query, fragment, `%` escape, white
space, control or non-ASCII character, and brackets only around one IPv6 host right after `://` (wallet-rpc
first tries an IPv6 reading that takes a later `://[`, and the host up to the last `]`). The port must be
written out (1 to 65535), and nothing but a single `/` may follow it: wallet-rpc reads a missing port as port 0
and asks the node at its root whatever path is given, while the program would check port 80 or 443 and the path,
a node the wallet never reaches. A stored address that
breaks the rule stops the wallet from opening until its node is changed (Manage). The program's own node checks
follow no redirect and read at most 64 KiB, and what a node says in an error is cleaned before it is shown.

### Encryption to the node

An `http://` node address is unencrypted, so anyone on the network path sees, and can alter, the wallet's
traffic with that node. The built-in presets are listed by how the node is authenticated: `.onion` nodes first (Tor
carries them and the address authenticates the node; they are listed only while the route is Tor or a proxy), then
`https://` nodes, then, under *Plain http (not authenticated)*, the `http://` ones, which a Tor exit relay or your
network can read and change. Each picker entry ends in `ONION`, `HTTPS` or `HTTP`, and a plain `http://` address on
another computer, picked or typed, gets a closable note saying so. An entry is bundled only from an address its operator
publishes or answers on, with the place and date recorded in the source list in `RemoteNodes.cs` and checked again
before each release (RELEASE.md). No `https://` preset carries a bundled pin, which would go stale when the operator
renews a certificate: the first use of the node reads its certificate and offers the pin, as for a typed address.
A new mainnet wallet is offered the Cake Wallet `.onion` node on the built-in Tor and its `https://` node otherwise,
when its node field still holds the address the program put there and the default node in Settings was never changed.
A wallet saved with a node that is no longer a preset keeps it as an ordinary address.

The wallet header shows the connection type beside the route. `HTTPS (pinned)` requires the stored certificate.
`HTTPS (session only)` accepts the certificate seen at startup for this session. `HTTPS (unchecked)` means certificate
checks are off. Both unchecked HTTPS and unencrypted HTTP use the warning color. Other labels include `Onion`, `I2P`
and `Local`. For a new HTTPS node the wallet waits for a certificate decision before displaying the status and
starting the connection. Xrypt determines the label from the address and trust rules below. The node cannot supply
the label. **Manage → Name & node** shows the corresponding status for the address in the field.

For an `https://` address the program starts
monero-wallet-rpc with `--daemon-ssl enabled` (and restarts it the same way when a wallet's node is switched), so
the connection must be TLS and never plain HTTP. Without that, wallet-rpc's default would fall back to plain HTTP if
the TLS handshake failed, and an attacker on the path could quietly remove the encryption. An `http://` node keeps
that default: wallet-rpc first offers TLS on each new connection and falls back to plain HTTP, so the node sees a TLS
attempt, and one that accepts it gets an unverified TLS session.

Manage wallet, Name & node can pin the certificate of an `https://` node. The SHA-256 fingerprint of the
certificate the node shows is then kept with the wallet in the vault, in a field every slot writes, so a pin does not
tell a real profile from a decoy. monero-wallet-rpc starts with `--daemon-ssl-allowed-fingerprints` for that node and
without `--daemon-ssl-allow-any-cert`, and accepts the node only when it shows that exact certificate, directly and
through Tor or a proxy alike. The program's own checks (Test, Add to backups, the sync line and the watch for a silent
node) apply the same rule. Only the certificate the node shows is compared, not the chain above it or the name in it,
which is how wallet-rpc checks a pin, so a certificate from a public authority is pinned by the node's own
certificate and never by the authority's. Pinning another
certificate than the one the wallet's backend runs under, removing a pin, and any move to or from a pinned node restart
the wallet's backend, so every certificate decision takes the launch path. The new backend resumes where the old one
stopped, without a rescan, unless a node that does not answer held the old one up before its first scan was done (see
[Backup nodes](#backup-nodes)).

A node switch made on a running backend (`set_daemon`, which the engine offers to other callers and the program
uses where no restart is needed) follows the same rules. To a pinned `https://` node it sends the pin
(`ssl_allowed_fingerprints`) with `ssl_allow_any_cert` false. `ssl_allow_any_cert` true goes only to a node you
chose to use without checking, a node on this computer, and an `.onion` or `.i2p` node. The switch without a check
reads your choice from the open wallet's own record (its node or a backup marked not to be checked) and refuses any
other `https://` node on another computer, so no caller of the engine can send `ssl_allow_any_cert` to such a node
you did not choose to leave unchecked. The exceptions above (a node on this computer, an `.onion` or `.i2p` node, and
an `http://` node, which is never sent it) switch as before, a failover to one of them included. An `https://` node on
another computer whose certificate has not been read yet is refused for a live switch, because only a launch reads
a certificate first. This was probed with monero-wallet-rpc 0.18.5.4, which applies the pin to the running wallet,
connects under the right one and refuses another certificate.

When a pinned node shows another certificate, nothing syncs from it, since wallet-rpc refuses it too. The sync line
says the certificate changed, a closable notice gives the new fingerprint, and after about a minute the wallet moves to
its first backup node that answers, as for a silent node. Nothing is pinned again by itself: Manage offers to trust the
new certificate or to remove the pin.

A pin proves that the node is the one whose certificate was pinned, so nobody between the computer and the node can
pose as it. It does not prove that the node is honest: a node someone else runs can still lie about the chain (see
below), pinned or not. A certificate also changes when it is renewed. monerod's own certificate (`monerod --rpc-ssl
enabled` writes `rpc_ssl.crt` into its data folder and keeps it across restarts) stays the same, while one from a
public certificate authority, such as Let's Encrypt, is usually replaced every 60 to 90 days, and each renewal shows as
a changed certificate. The new fingerprint is worth comparing with one the node's operator gives out before it is
trusted.

An `https://` node on another computer is not used without a certificate check unless you choose so. When a wallet
starts on such a node and has no pin for it, the program first reads the certificate the node shows (the TLS handshake
only, no request, by the wallet's own route: the built-in Tor, your proxy or direct) and starts monero-wallet-rpc
pinned to that certificate for the session, exactly as for a stored pin. Every later connection of the session is
compared with it, so a certificate that changes during the session is handled as a pinned one that changed. The wallet
screen then shows the fingerprint in a closable notice with two choices: *Pin this certificate* keeps it for every
session (without a restart, since the backend already runs under it), and *Use without checking* stops the check for
that node from its next start, or at once with a restart when the node already shows another certificate than the one
read, since nothing syncs until then. Closing the notice decides nothing, and it returns at the next start. Nothing is ever
pinned by itself. The choice not to check a node is kept with the wallet in the vault, in a field every slot writes
(empty when there is none), so it does not tell a real profile from a decoy either, and Manage and the backup list show
such a node as "Not checked". *Remove the pin* makes a node one that is read at its next start, not one that is not
checked. A wallet from an earlier release whose `https://` node was never pinned meets it this way at its next start.
A secure wallet takes the pin, or the choice not to check, of its stored wallet's node, and is read first otherwise;
since it keeps nothing, its notice has no buttons and says to pin the node in the stored wallet's Manage.

Trust on first use cannot tell the node from someone who already intercepts the connection at that first read: the
certificate read is then the impostor's, and the wallet runs under it until you check it. Compare the fingerprint with
one the node's operator gives before you pin it. Through Tor, the exit relay is on that path for a clearnet node, which
is one more reason to prefer an `.onion` node or your own.

If the certificate cannot be read (the node is down, Tor or the proxy does not carry the connection, or the node shows
none), the wallet does not start and nothing connects to the node; the message at the top offers Retry. A wallet whose
node is not pinned yet therefore cannot start while that node is down, whereas a wallet whose node is pinned, or chosen
not to be checked, opens as before.

A node you chose not to check starts as an unpinned node did before: the program adds `--daemon-ssl-allow-any-cert`,
because monero-wallet-rpc (v0.18.4) refuses `--daemon-ssl enabled` with only system certificate authorities, and its
CA-file option does not check the host name, so it cannot verify an `https://` node the way a browser does (its
default accepts an unverified certificate too, with a log warning). This keeps the traffic encrypted against someone
listening, but someone who can intercept the connection can impersonate the node. An `https://` node on this computer
that is not pinned is treated the same way, without being asked: nothing crosses a network to reach it, and another
account on its port is what the owner check above is for, so it is never read first, and Manage can still pin it. A
`.onion` node reached through Tor (the built-in Tor, or your own SOCKS proxy) is encrypted and authenticated by Tor
itself, and is not offered a pin. The short-lived helper backends that only make a new seed, or check that a seed or
keys typed for a new wallet open, do not read a certificate first either, so for a node not pinned yet they start
with `--daemon-ssl-allow-any-cert`, like a node you chose not to check. They do reach the node you entered: making a
seed asks it for the chain height, and a check may start a scan before it reads the address and stops. What they get
from it stays in a throwaway wallet that is deleted: the seed and the address are made or read on this computer, and
the restore height of a new seed comes from the program's own reading of the node, not from the helper. That reading, too,
takes any certificate of a node not pinned yet: the height is capped by an estimate from the clock, as for an `http://`
node, and a refusal would have the new wallet scan the whole chain. So someone who
can intercept that connection learns that a wallet is being made or checked and from which height, which the real
backend, pinned or read first, tells the node anyway, and can answer the helper wrongly to no effect. A pinned node
keeps its pin there, and a node you chose not to check stays unchecked; only a node not yet read is reached unchecked
(`MoneroProcessManager.LaunchTrust`). The check before a secure wallet opens reads the stored wallet's node first like the
secure wallet itself.

The program's own checks follow the backend: a pinned node, and the wallet's node under the certificate read at its
start, must show that certificate, and a node you chose not to check may show any. *Test* of a node typed in Manage
that is not pinned yet checks its certificate against the system's certificate authorities and the host name, so it
refuses a self-signed one. An `.onion` or `.i2p` node is not checked that way: the backend accepts whatever certificate
it shows, so these checks do too, and its name is what authenticates it. *Test* in Settings and the startup screen say of
a node elsewhere with a self-signed certificate that it answers and that no authority confirms its certificate. *Switch to this node* and *Add to backups*
wait until such a node is pinned or chosen not to be checked; their first press reads its certificate.

Every TLS connection the program makes itself (node checks, *Check certificate*, price rates, *Check for updates*, the downloads of
monero-wallet-rpc and Tor) builds the certificate chain only from what the server sends and the certificates on this
computer, and checks no revocation online. .NET would otherwise download a missing certificate from an address the
server's certificate names, outside Tor and the proxy, so whoever answered the connection would learn your IP address.
An unpinned `https://` node that leaves out a certificate of its chain therefore fails *Test* until it is pinned, and
*Check certificate* shows it as "Self-signed, or not made for this address". No
TLS session is resumed either, because a session offered again on another wallet's Tor port, or after a lock, would
show the server that both connections come from one program.

Through Tor or a proxy, monero-wallet-rpc refuses to open or create a wallet for any node it cannot verify (anything
but a pinned node, or an `.onion` or `.i2p` address with a port) unless it is given `--daemon-ssl-allow-any-cert`. A
pinned node and a node read first are verified that way and need no flag; the program passes it with `--proxy` only for
a node that is not checked. Tor hides the IP address from the node, but an `http://` node's traffic is readable between
the exit relay and the node, and nothing proves that an `http://` node is the one you meant. Use a pinned `https://`
node, an `.onion` node, or your own, for that.

### The height a new seed starts from

A node also supplies the chain height a new seed starts scanning from. A height above the block that holds a
payment would hide that payment until the wallet is restored with an earlier height, so the program never
accepts more than the clock-based estimate that monero's own wallet uses
(`wallet2::get_approximate_blockchain_height`), minus a one-day margin. That estimate is only as good as the
computer's clock: one set more than about six weeks ahead puts it above the real tip, and a lying node can then
set a start height past the chain (a clock set back only makes the wallet scan more). A node can still lie in many other ways
(balances, history, fees), and a node you do not run is trusted for all of them. The review points out a fee above
0.01 XMR, and one above 1% of the amount once it is more than 0.001 XMR (a tiny payment always costs more than 1%). An
inflated fee below that is shown only as its figure.

### Backup nodes

Each wallet can keep up to four backup nodes. They are chosen by you (nothing is fetched from anywhere), tested
through the wallet's route before they are added, and refused when the node says it is on another network.
When the program's checks of the wallet's node fail for about a minute (at least twice), the wallet asks its
backups in order and moves to the first one that answers on its network, is not still syncing and is not far
behind, by the same path as *Switch to this node*, so a node reached another way restarts the backend.

monero-wallet-rpc answers nothing while it waits for a node, which takes minutes when the node says nothing at all (a
computer that is off, a firewall that drops packets). The program therefore keeps asking the node itself, by the
wallet's own route, and does not wait for the backend: when the node is silent, a move ends the backend and starts it
on the new node. It then resumes from what the old one stored, which it does once its first scan is done, or from the
kept sync progress it was opened with. A wallet that was still in its first scan scans again from its restore height,
and the notice says so.

- It never moves while a payment is being confirmed, sent or relayed.
- A route that is down (Tor not connected) does not count against the node.
- A wallet on your own local node is never moved automatically.
- When no backup answers, or none that answers can serve the wallet, it keeps its node and tries the backups again after
  about five minutes. The notice says which of the two it was.
- The list goes round in its own order, so a node that failed is tried again only after the others.
- A pinned node keeps its pin as a backup, and is asked and used under it; a pinned node that shows another
  certificate counts as one that did not answer.
- A node you chose not to check keeps that choice as a backup, and is asked accepting any certificate.
- A backup not pinned yet is read first, by its own route, and asked under the certificate it showed; the restart after
  the move reads it again and offers to pin it, and the notice of the move says its certificate is not pinned yet. One
  whose certificate cannot be read counts as one that did not answer. The wallet never moves to a backup it could not
  authenticate in one of these three ways.
- *Switch to this node* and *Add to backups* take the pin, or the choice not to check, made for the address in Manage
  with it.

A move re-seals that profile's slot like any change of node. The list, the pins and the nodes chosen not to be
checked are sealed with the wallet and written in every slot (empty when there are none), and the log records nothing
about them.

## Price rates

Price rates are off by default. With *Price rates* on (Settings, Network & privacy) and a service chosen, Xrypt
asks that one service for the price of XMR about every 5 minutes (a wait of 225 to 375 seconds, measured on a
clock that changing the computer's clock cannot move), only while a wallet is open and selected (also while
Settings is open or the window is minimized), so a locked program asks nothing. The request is a `GET` over https to a fixed host and path, with no key and no way to
enter another address: CoinGecko `api.coingecko.com/api/v3/simple/price` (asked once for USD, CAD, EUR and
GBP), Coinpaprika `api.coinpaprika.com/v1/tickers/xmr-monero`, or Kraken `api.kraken.com/0/public/Ticker`. The
last two are asked for the chosen currency (Kraken quotes USD and EUR only). The request takes the same route as
the wallet's other traffic (the built-in Tor or your own SOCKS proxy), and with the Direct route it is not sent
at all. With the built-in Tor it goes out only while Tor is connected, never starts Tor (Tor you stopped stays
stopped), and uses Tor's shared port rather than a wallet's own. It uses the same client as the node checks (the system proxy is ignored), follows no redirect, is cut off after 10 seconds and 32 KiB, and
anything that is not exactly the documented answer is ignored.

The service learns the route's exit address, the 5-minute rhythm and, for Coinpaprika and Kraken, which currency
was chosen. It does not learn the wallet, the balance or any address, and the same holds for a decoy, which is
shown and asked exactly like a real wallet. The figure is an estimate, is shown for Mainnet wallets only, is
hidden with the balance, and is never used for a payment. A failed request keeps the last good figure with its
age, and a figure older than an hour is not shown.

## Check for updates

The answer is not signed. A hostile network, or whoever holds a certificate for the address, can hide a newer
version or name one that does not exist. It can install nothing, because the check only reads a version and nothing
is downloaded. Verify a release itself as [README.md](README.md#verify-a-download) describes.

Nothing checks for updates on its own. Each press of *Check for updates* (Settings, under About) sends one `GET`
over https to a fixed address, `api.github.com/repos/Xrypt-Wallet/Xrypt-Wallet/releases/latest`, and reads only
the tag of the release it names (`v1.0.9`). The version is compared with this program's and the answer is shown in
fixed words. Nothing is downloaded, installed or run, and *Release page* opens the official releases address fixed
in the program, never an address from the answer. The request takes the route of the price rates (the built-in Tor
once it is connected, or your SOCKS proxy) and, unlike them, goes directly when you chose Direct, because you
pressed the button. It uses the same client as the node checks (the system proxy is ignored, no redirect is
followed), is cut off after 30 seconds and 512 KiB, and sends no header beyond a `User-Agent` of `Xrypt` and the
`Accept` GitHub asks for. GitHub learns the route's exit address (yours on Direct), that a copy of Xrypt asked,
and when. To check without the program, open the releases page and compare the newest tag with Settings.

## Swapped and lookalike addresses

Some malware and scams go after the address rather than the wallet.

### Clipboard swapping

A clipper watches the clipboard and, the moment an address is copied, puts its own in place, so the address
pasted into a chat or a payer's wallet is the attacker's. For four seconds after an address (or a payment link)
is copied from Xrypt, the program reads the clipboard ten times a second. A different address in its place (bare
or in a payment link, even a link Xrypt itself would refuse to pay) is cleared away each time it appears, and a warning
stays on screen until it is dismissed. When the clipboard could not be cleared, the warning says that the other address may
still be there. The "copied, the clipboard clears in 30 s" message that was showing goes at once, so it cannot contradict
the warning.

- Copied addresses are kept out of the Windows clipboard history and cloud clipboard, and cleared after 30
  seconds if they are still there. On Linux and macOS a copy carries the hints that clipboard managers there
  honor (`x-kde-passwordManagerHint`, read by Klipper and others, and the nspasteboard.org concealed and
  transient types on macOS). A manager that ignores them keeps the copy in its history, possibly on disk.
- The Browser link's *Copy* button asks the program to do the copy (only for an address the program gave
  that browser since the unlock), so it gets the same protection. The extension does not write the clipboard
  itself.
- The watch keeps looking for the whole four seconds. A clipboard read that fails, or an empty clipboard, does
  not end it, so a clipper that empties the clipboard first is still caught when it writes its address.
- A clear of your own copy that failed is tried again at the next lock, exit or timer. An address that another program
  put there is not cleared after the four seconds.
- The seed, its offset, the view and spend keys and a decoy's seed are shown as plain text that cannot be
  selected, since a selection copy would bypass all of this. The view key has its own copy button.
- On the wallet screen, a selection copied with Ctrl+C or the context menu (an address, a transaction ID or key,
  a proof) goes through the same copy as the Copy buttons, with the same protection.

What happens to an address copied from another program (a web page, an email) before it is pasted into Send is
out of Xrypt's sight. The next check covers that case.

### Lookalike addresses

Address poisoning, and clippers that grind addresses to resemble yours, rely on people checking only the first
and last few characters. The Send form and the confirmation call out an address that begins and ends with the
same four characters as a contact's, one of this wallet's addresses, or one paid before, without being it.

- "This wallet's addresses" and "paid before" cover every account of the wallet, not only the one on screen,
  and are kept across a switch of account (the other accounts are read again every couple of minutes). "Paid
  before" also holds the recipients of the payments recorded in the vault, so they are known from the unlock on,
  before the scan has found those payments again.
- A payment cannot be reviewed until the account's addresses have been read once after an unlock or a switch.
- Every recipient that looks like a known address is named on the confirmation, and *Send now* looks once more,
  so a lookalike that only became known after the review stops the click once (and holds the button again).
- Four characters at each end are compared. Eight independent Base58 characters have 58^8 combinations, about
  1.3 x 10^14 (the three at each end compared before 1.0.9 gave 58^6, about 3.8 x 10^10). The first characters of
  an address depend on the network and the address type and are not random, so a real match, and the work of
  grinding one, is less than those figures say. Check the full address.
- Paying a lookalike once does not make it trusted. Only contacts and this wallet's own addresses count as known.
  A contact's address is checked for its shape when saved, not for its checksum, so a mistyped one is kept and
  counts as known (paying it is refused at *Review*, which checks the checksum). Contact names and notes are shown
  as you typed them.
- On the Send form and in the review, the warning sets the address beside the known one (a recipient's at its
  own row, or under its own heading), with the characters that differ in bold and underlined (not by color
  alone), and the first and last six characters of every recipient are set apart in the form and in the review.

An integrated address (106 characters, a primary address with a payment ID in it) is still accepted, since old
payment requests use one. The review then shows a note asking for a subaddress where possible, and *Send now* stays
off until *Use integrated address* is pressed, which also closes the note.

Neither check stops malware that changes what Xrypt itself shows, or a lookalike of an address Xrypt has never
seen. Compare the whole address when it matters.

## Coin control

### Frozen coins

The Coins tab lists the selected account's unspent outputs (each payment received is one), with the label of
the address each arrived at. Freezing a coin (monero-wallet-rpc's `freeze`) makes the wallet leave it out of
every transaction, Send max included, until it is unfrozen. This matters even with Monero's ring signatures,
because a transaction that spends several of your coins together tells its recipient, and anyone they share it
with, that those coins belong to one person. Freezing a coin received from an exchange, for example, keeps it
out of an everyday payment.

The wallet file that holds wallet-rpc's own frozen flags is restored from the seed at every unlock and shredded
at lock, so the frozen list lives in the vault (`"frozen"`, key images only). Every slot carries that field,
empty or not, so it does not tell a real profile from a decoy. After an unlock, a coin is frozen again as soon
as the scan finds it, and every send applies the list again right before the transaction is built.

A coin the scan has not found yet cannot be frozen, because wallet-rpc does not know it. While any listed coin is
not frozen in the running wallet and the scan has not caught up, a payment waits with a message instead of being
built. The freeze and the build run under the refresh gate with wallet-rpc's own timed refresh off for those
moments (turned on again straight after), so the scan cannot find a coin between them. A coin the wallet never
finds (spent, or not this wallet's) does not hold payments up once the scan has caught up. A watch-only wallet
cannot freeze, because computing a key image needs the spend key.

### Choosing coins

In a send you can tick the coins a payment may spend. Every other coin of the account is frozen in wallet-rpc
for the build and thawed straight after, under the coin-control gate with the wallet's own refresh paused, and
the vault's frozen list is never touched. What wallet-rpc built is checked against your choice by the key images
it says it spends, so a payment that strays is thrown away before the review. A freeze left by a crash or a lock
is undone by the reconcile that handles kept files. The review names each coin by the label of the address it
came in at and says, as a guess (Monero's rings hide the real inputs), when coins from addresses with different
labels would be spent together. The coins are read the same way for every wallet and profile.

### Restore height

Lowering the restore height scans again from the seed. Raising it first says what it hides, and is capped at
what Xrypt can confirm the chain has reached. The new height is sealed with a new password for the wallet's own
files, so files kept from the old scan never resume it. A change is refused while a payment is reviewed, sent or waits
to be checked or while the wallet is starting, and a raise also while the coins of the wallet cannot be read.

The suggested later height keeps every unspent coin the scan found, over all accounts, frozen and locked coins
included, less 720 blocks for a reorganization. A node that reports a low tip only lowers the suggestion, and a high
one is capped by the clock. What cannot be detected is a node that withheld an old payment, gave false block heights,
or reported a coin as spent when it is not: a raise keeps such a coin hidden for longer. If you suspect that, press
*Scan from the first height again* with another node. The first height is stored in every slot of the vault, so it
marks neither a decoy nor a raised wallet.

## Offline signing

A watch-only wallet (Tools, Offline signing) prepares payments, and a full wallet opened with *No connection* signs them.
This protects the spend key and the choice of recipient from an online computer that is under someone else's control.

**What the signing computer checks.** The review is made from what monero-wallet-rpc decodes from the payment itself with
the signing wallet's keys. Nothing shown is a claim of the online computer. Every recipient, the fee, the change, a
payment ID and an unlock time are shown, and the lookalike check runs against the contacts of the signing computer. Xrypt
signs a payment only if its change returns to the main address of an account saved in the vault, and the review names that
account. An account that only wallet-rpc knows does not count, because the file from the other computer can add accounts to
wallet-rpc, and a wallet restored from the seed would not find change sent there. Any other change is listed as a recipient.
Xrypt also does not sign a payment with an unlock time, a plain (unencrypted) payment ID or other extra data that Monero's
wallets do not write today, more than 16 recipients, or amounts that do not add up. It relies on monero-wallet-rpc to check
the rest of the set, which only 0.18.5.3 and later do, so an older one is refused for signing. Empty outputs are refused when
they go to an address of their own. Those that go to a recipient or to the change address are not seen: no money goes astray,
but the unusual number of outputs marks the payment on the chain, and its higher fee is shown.
Signing takes the vault password and a click. The set that was reviewed is held in memory and is the one signed, so
changing the file afterwards has no effect. Signing is refused when the wallet has a connection.

**What it cannot check.** A hostile online computer can prepare a payment to an address of its own, and the review then
shows that address. Compare it with what the recipient gave you by another way. It can also choose a high fee (shown),
choose which coins are spent, refuse to send, or keep a signed payment and send it later. If it asks you to sign the same payment
again, Xrypt warns when recipients and amounts repeat, also after a restart of the backend, but only until the lock, or
until a secure wallet is closed: nothing about signed payments is stored. If the repeated payment uses other coins, the warning says that the recipient would be paid
twice. It can also fill a file with made-up coins that keep the backend busy: 80 of them took half a minute here, more take
longer, and a call is given up after five minutes. Locking ends it at once.

**What the online computer learns.** It holds the private view key, so it sees every payment received. With key images it
also sees what is spent, now and for every coin in the file. A signed payment also
carries its transaction key, so the watch-only wallet can prove that payment. It never receives the spend key.

**What the node learns.** Importing key images sends all of them to the node in one request. A node could then tell that
they belong to one wallet and recognize each later spend. The import therefore runs only with `monerod` on this computer
under your own account. A payment is not prepared while a coin it could spend has no key image, because
monero-wallet-rpc would treat a spent coin as unspent.

**The files.** Each is text with one readable line (that it is an Xrypt offline file, its version, kind and network), then
content encrypted with AES-256-GCM under a key made from the private view key and a random salt. Whoever finds a file
learns that line and its size, which grows with the number of coins. Whoever also has the view key can read it, and key images then
show which coins are spent. The encryption finds damage and files of another wallet. It does not protect against whoever
controls the online computer, because that computer holds the same key. A file of another kind, network, version or
wallet is refused by name, and one above 16 MB is not read. Files are written for your account only and opened
only when you choose them. The default file name holds the kind and the day. Delete them when you are done; on an SSD or
a USB stick, deleted data can remain.

**Sending.** A signed payment follows the rules of *Send now*: it is recorded in the vault, marked as one to check, before
it is sent, and only an answer that names the same transaction clears the mark. Until then no other payment can be
prepared or sent, except the same one again, which cannot pay twice because it spends the same coins.

**What is kept.** Payments under review, signed payments not saved yet and signing history end with the lock. Key images
are not written to the vault. With *Remember sync progress* on they are part of the wallet's files in the encrypted
`wallets.cache`. Neither payment files nor key images are written to the log, and errors of monero-wallet-rpc that quote key
images are replaced with Xrypt's own text. The screens and files are the same in every profile.

**What was tested.** The whole path was run with monero-wallet-rpc and monerod 0.18.5.5 on a private regtest chain, with a
test that the signing side opens no connection. It was not tested with a hostile file made to use much memory in
monero-wallet-rpc: Xrypt limits the size of the file, not the memory the backend uses to read it.

## Remember sync progress

Settings, Security, *Remember sync progress between unlocks* is off by default. Without it nothing of a wallet but
its seed (or keys) and restore height outlives a lock, so every unlock scans again from that height. A seed wallet
restored this way must open to the main address recorded for it; otherwise it stops with a failure and shows no
receive address. With it on,
each open wallet's monero-wallet-rpc files are taken as the vault locks: its keys file (encrypted by wallet-rpc
under the wallet's own random password) and its wallet file (the scan, the coins, the history). They are kept in
`wallets.cache` beside the vault, and the next unlock opens them, so the wallet continues where it stopped.

- **Built like the vault.** `wallets.cache` is always 128 MiB, in two parts of 64 MiB, one per vault slot, whatever
  they hold. A password's part is sealed with AES-256-GCM under keys derived (HKDF-SHA256) from that slot's key,
  so only that password reads it. A part nobody wrote is random bytes, which a sealed part cannot be told from.
  Every lock with the setting on (also one that opened no wallet, which carries on what was kept before)
  rewrites the whole file through a temporary copy, with its own part sealed afresh and the other copied byte
  for byte. While another program holds the file, it stays as it was, and what this lock had to add is not kept. To
  someone with no password, the file shows neither whether there is a second password nor how many wallets each holds.
- **What it shows.** Whoever opens a wallet with its password, the duress one included, can see how far that
  wallet had synced when its password was last used, and so roughly when that was. A decoy kept months behind
  shows it. Whoever holds a password can also tell whether its own part opens. A `wallets.cache` whose part does not
  open for the duress password was written by the other password (the setting was turned on while the main
  profile was open, and the decoy has not been opened with it on since), and one written after the decoy's last
  scan shows that another profile locked later. A profile opened once with the setting on leaves a part its
  password reads. If you rely on the duress password, open the decoy now and then, or leave this off. As with the
  vault, copies of `wallets.cache` taken at different times show which part changed.
- **Wipe-on-duress** makes the wiped profile's part unreadable, because its keys came from the slot that was
  wiped. Its bytes stay until the session that wiped next writes the file (its lock with the setting on, or a
  change of its password), which replaces them with fresh random bytes instead of copying them on, and
  overwrites the version it replaces. Until then they look as random as before. The unlock that wipes does not
  write the file, just as a normal unlock does not. A lock before sleep does not write it either, and the bytes
  it leaves are then carried on by later writes, still unreadable.
- **Checks.** Kept files are used only for the wallet they were taken from. Each is bound to the wallet's
  secrets (an HMAC under the part's own key), and the wallet that opens must have the main address recorded with
  them, as well as the wallet's own. Otherwise, or when files from another wallet-rpc version do not open, the
  wallet is restored and scans again.
- **Removing a wallet** seals its profile's part again without it at once, so its kept history does not stay
  readable with that password.
- **Room.** A synced mainnet wallet file is about 15 to 30 MB (wallet-rpc keeps every block hash since its newest
  built-in checkpoint), so a part holds two to five mainnet wallets. The wallet on screen at the lock goes first,
  and one that does not fit is left out and scans again.
- **Lock and password.** A lock waits up to 20 s for a scan step in progress before it takes a wallet's files,
  and after that the wallet is not kept this time. Changing a password, from an open wallet or from the
  unlock screen, seals its part again under the new key when the file exists, and creates none. Turning the setting off
  overwrites the file and then deletes it (see [Secure deletion on SSDs](#secure-deletion-on-ssds)), and while it is
  off every lock does the same to a `wallets.cache` still there (earlier versions could write one at a password change
  made from an open wallet), except while settings read badly wait for review.

## Secure wallet

A secure wallet (Add wallet, or Manage, Accounts) is a separate wallet made from the open wallet's seed and a
passphrase typed at each open. It is meant for funds the vault password alone must not open, so a stolen vault,
or a stolen seed, does not reach it without the passphrase.

- **The passphrase is never stored.** It is typed into memory that can be zeroed, sent to wallet-rpc, and zeroed
  after the first open. The password of the wallet's files is not the passphrase, and stays longer: in one pinned
  buffer, until the scan is done and the waiting transactions were read again, or until the wallet closes. With a node
  that never answers, that is as long as the wallet is open. For files you keep, that password opens them, so a capture
  of the program's memory in that time together with those files gives the wallet. The vault, the sync cache, the settings and the log record nothing of the wallet, and the
  Browser link cannot reach it. A typo opens another, empty wallet, and money sent there is lost.
- **Nothing is kept by default.** Every open scans again from the height you type. Labels, accounts, frozen coins
  and proofs last only for the session, and new addresses start again from the first subaddress.
- **Its files can optionally be kept** in a folder you choose, under a name you type. The wallet files' password
  is derived from the passphrase with Argon2id (at vault strength, salted with the seed words and the network), so
  the passphrase must be at least 12 characters. Network folders and Xrypt's own folders are refused, judged where the
  folder leads, so a folder that is a link to a share is refused too (on Linux and macOS, a folder whose mount .NET
  reports as a network file system: NFS, SMB, 9p, sshfs, WebDAV and the like; a mount of a type it does not know is
  not refused). The files are written back at close or lock, after the same
  network check. A failed write at close keeps the wallet open and offers *Close and
  do not keep its files*, and a failure at a lock is reported only at the next unlock with the same password, and
  only while the program keeps running: it is held in memory, so quitting the program loses the report (the folder
  keeps its earlier files and the wallet scans again, so the funds are safe). A lock waits 20 seconds for a drive that
  stops answering. Then it goes on and zeroes the vault's key, and the copy of the files in memory is zeroed when the
  drive ends the write. Two open secure wallets cannot save under one name in one folder. Closing
  is refused while a payment is being confirmed or sent, and asks once more when a payment may be unchecked.
- **Copies Xrypt cannot wipe** are wallet-rpc's own memory, strings made while the
  passphrase is shown, and a passphrase pasted or set through UI Automation.
- **Restore height.** It cannot be changed while a secure wallet is open. Close the wallet and open it again with
  the new height.

## Seeds, passwords and exports

**A stolen seed.** The 25 words are the wallet. Whoever reads them (from a photo, a backup file an information
stealer finds, a paper copy) can spend from it anywhere, and nothing on this computer can stop that. A new wallet
can be given a seed passphrase (Monero's seed offset) when it is created. The words then open it only together
with the passphrase, and alone they open a different, empty wallet. The vault keeps both, so unlocking works as
before. The backup file says that a passphrase is needed but does not contain it, and Manage, Show seed shows it
beside the words. It protects the words, not the vault, since whoever unlocks the vault can see both. It cannot be
recovered, so forgetting it loses the funds. A seed passphrase cannot contain a character above U+FFFF (most
emoji), new or imported. Text goes to monero-wallet-rpc as plain UTF-8, as other wallets send it, but up to
version 1.0.2 Xrypt sent such a character escaped, and every released monero-wallet-rpc then hashes other bytes
than other wallets do, so the same words and passphrase restore a different wallet elsewhere. A passphrase set
with those versions (stored, or typed for a secure wallet) is still sent in that earlier form, so its wallet opens
as before; to be able to restore it in another wallet, move its funds to a new wallet. For such a wallet, Manage,
Backup says so in a notice that can be closed, and its note says the seed and passphrase restore the wallet only in
Xrypt instead of anywhere. An offset typed for a seed made in another wallet is refused with the reason that Xrypt
would open a different wallet from it. Messages to sign or check go as plain UTF-8.
A key tied to this computer (its TPM, Windows Hello) would do the
same against a stolen seed but would also lose the funds with the computer, and Xrypt does not do that.

**Weak passwords.** Argon2id raises the cost of each guess, but a short or common password can still be guessed
offline by anyone with a copy of the vault. Use a long passphrase with high entropy. A new or changed vault
password, the duress password included, must be rated Fair or better, which the program's estimate puts at 40 bits
or more; up to 1.0.8 the floor was Weak, 28 bits. A vault made earlier still opens with a weaker password and is
not made to change it. The estimate discounts common words, sequences, keyboard runs and repeats, but it is a
heuristic, not a full dictionary model (`zxcvbn` would be better), so a password it rates Fair can still be easy to
guess. The floor is applied by the program's screens, not by the engine.

**What you export or share.** History CSV exports are plain text and list every payment; the sheet before the export asks which rows and columns to write, and leaves the notes out unless they are chosen (a note that a spreadsheet could take for a formula, in whole or after a separator, gets an apostrophe in front), and a transaction ID in the file lets anyone holding it find the payment on the chain. A payment proof (a
transaction key) proves one payment and nothing else. A reserve proof tells whoever checks it how much was proven
(at least the amount given, or everything the wallet holds when no amount was given), and also which transactions
paid the proven coins and their key images, so the checker can recognize the transaction that later spends them. A signed message proves
control of the address. A watch-only wallet's private view key is sealed in the vault like a seed, and anyone
holding it sees every payment the wallet receives.

## Browser link

The Chrome and Firefox extension ([docs/BROWSER-LINK.md](docs/BROWSER-LINK.md)) can ask the running
program for its state, put a payment request in the Send tab and get a new receive address. It never holds a key,
a seed, a password or a balance, and it stores nothing, so an information stealer that copies the browser profile
gets nothing of the wallet. Payments are confirmed in the program, never in the browser.

### The channel

The Browser link is off until a browser is connected in Settings, and until then the program answers no browser
request (`not-connected`). Its local channel is open whenever the program runs, because a second launch hands a
clicked `monero:` link (or a request to show the window) to the running copy through it. Such a hand-off can only
open a payment request for review or bring the window forward. It never reads the state or gets an address. The
sender names itself ("chrome", "firefox" or "link"), and a program running as you can claim any of these, so this
limits what an install that never used the Browser link exposes but does not authenticate anyone.

Pairing requires an open wallet. The question expires after 60 seconds and is cleared when the wallet leaves the
screen: at a lock, an idle lock, a switch to another wallet or profile, or when Settings or another screen opens. A
repeated request does not extend it, and *Allow* pressed after it expired records nothing.
The first time a connected browser's extension reaches the open wallet, the program asks *A browser extension asks
to connect*, naming the browser and the extension id, with Allow and Deny (Allow is held for a moment, like
*Send now*). It remembers the answer until that browser is disconnected. This makes a first contact visible,
including an unpacked copy carrying the same key (it has the same id, so the question looks the same, and if you
did not just use the Browser link, deny it). It is not a secret that a program running as you could not get around,
by talking to the channel as "link" (which can only open a payment request) or by pressing Allow for you while
Enhanced Security is off.

The extension reaches the program through the browser's native messaging (Xrypt's own executable, started by the
browser only for the extension the host manifest names) and a local channel only your user account can open (a
named pipe that also refuses connections from the network, or a Unix socket in a private folder). The browser
starts the host only for the extension ids in its manifest (`allowed_origins`). The Chrome id comes from the
public key in the extension's manifest, so it is not a secret. An extension loaded unpacked with that key copied
gets the same id and can talk to the program, as can anything running as you, which can use the channel directly
anyway. The check keeps other installed extensions out, not a deliberate copy. Once the Browser link is in the Chrome
Web Store, a release will allow only the store's id. For Firefox the host allows the add-on id `bridge@xrypt.invalid`.
The Browser link's listing on addons.mozilla.org holds that id, so Mozilla signs no other add-on with it, but a
temporary add-on, or an unsigned one in Firefox Developer Edition or Nightly, can still carry it (see
[docs/BROWSER-LINK.md](docs/BROWSER-LINK.md)). For such an add-on the *Allow* question is the only barrier, and an
earlier *Allow* for Firefox also covers it.

**The native host answers only when a browser started it.** The extension id on the host's command line is text any
program can pass, so the host also checks its parent process before it reads a message, and exits when the check
fails.

- On Windows the parent, looking past the `cmd.exe` through which Chrome starts a host, must be `chrome.exe`,
  `msedge.exe` or `brave.exe` for the Chrome extension and `firefox.exe` for Firefox. The file must carry a valid
  Authenticode signature (checked without a revocation lookup and without fetching anything) whose signer is Google
  LLC, Microsoft Corporation, Brave Software, Inc. or Mozilla Corporation, matching the file name, and the file's
  signed version information must carry that same file name, so another signed program of the same maker does not
  pass. An unsigned Chromium build is refused.
- On Linux and macOS only the file name of the parent's program is compared, exactly (case counts), from one list per
  system:

  | Extension | Linux | macOS |
  |---|---|---|
  | Chrome | `chrome`, `google-chrome`, `google-chrome-stable`, `chromium`, `chromium-browser`, `microsoft-edge`, `microsoft-edge-stable`, `msedge`, `brave`, `brave-browser` | `Google Chrome`, `Microsoft Edge`, `Brave Browser`, `Chromium` |
  | Firefox | `firefox`, `firefox-bin`, `firefox-esr`, `xdg-desktop-portal` (through which the snap of Firefox starts a host) | `firefox`, `firefox-bin` |

  There is no signature to check. Any other browser (Vivaldi, Opera) is refused.
- On Linux a browser updated while it runs reads `<path> (deleted)` in `/proc/<pid>/exe`. Such a parent is refused
  like any other program, but the host then answers each message with "Xrypt or the browser was updated since it
  started. Restart it to use the Browser link." and notes it once in the log, instead of ending without a word. The
  same sentence comes back when Xrypt itself was updated while it runs: the host, started from the new file, refuses
  the running program, whose file reads as deleted. A deleted path never counts as a match.
- What remains: on Linux and macOS a program running as you can name its own file `chrome` or `firefox` and pass. On
  Windows a program running as you can start the host with a browser process named as its parent
  (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), so there the check is defence in depth, like the `settings.json` switch
  below, and not a boundary against a program running as you. On every system a program running as you can start the
  real browser with an extension of its own that claims the id (Firefox lets an unpacked add-on choose its id). The
  *Allow* question above is still the step a person answers.
- The check is on by default. Only a top-level `"BrowserParentCheck": false` in `settings.json` turns it off, and a
  missing, unreadable or damaged file, or any other value, keeps it on. It exists for the automated browser link
  tests. No screen and no request changes it, and a program that can edit `settings.json` can do more than that
  already.

On Linux and macOS the channel itself also checks the program at the other end, since the system's own check
compares only the user. The running program serves a connection only when the peer (read from the kernel:
`SO_PEERCRED` and `/proc/<pid>/exe` on Linux, `LOCAL_PEERPID` and `proc_pidpath` on macOS) runs as you from
Xrypt's own program file, which the native host and a second launch do. The native host and a second launch in
turn send only to a listener that runs from their own file. Whatever cannot be read counts as another program, so
where `/proc` is hidden the Browser link and `monero:` hand-offs stop working. Two copies of Xrypt installed in
different places therefore no longer hand links to each other. A program that removes the socket and listens in its
place is refused. This does not stop a program running as you from injecting code into a real copy of Xrypt as it
starts (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`), which then passes as Xrypt. On Windows the pipe's access list admits
only your local logons and the running program serves every caller it admits, while the native host and a second
launch send only to a listener that runs from their own file, as before.

With Enhanced Security on, on Linux, the running program is closed, and nobody but root can read which program file
it runs from. A second process of the same program file then holds the channel, started before the program closes
itself. It makes the same checks and the native host and a second launch check it as above. It passes requests on to
the program over a socket pair that no other process can open, and holds no wallet and no vault. It serves only a
parent that runs from its own file. A program that can read it (your account's programs, where
`kernel.yama.ptrace_scope` is 0) sees payment requests and the replies described below, and can send requests of its
own, which is what such a program can do to all of Xrypt without Enhanced Security.

### What the browser gets

The native host passes back only the fields each kind of reply has, after checking them. Replies carry the state
(locked, unlocked, not set up, and whether an unlocked wallet is ready) and, when asked for and allowed, one new
subaddress with its network. They never carry a wallet's name, balance or history, the program's version, or the
network or kind of the wallet on screen. At most 6 payment requests, 5 new addresses, 10 *show*, 10 *copy*,
3 pairing questions and 60 *status* requests a minute are accepted from each sender (Chrome, Firefox, a link).
Each native host handles up to 20 messages a minute and then ends. The extension starts a host for every message,
so that limit alone does not bound a flood: the running program also accepts at most 20 requests a second over all
connections and answers the rest *too-many*, and of the hosts started while the program is not running, one starts
it (it holds `host-start.lock` in the data folder open without sharing until it ends, or lets go at once when the
start fails) and the others wait for it. Links and browsers have separate per-sender limits. A pairing
question asked again while it
shows changes nothing, so it neither raises the window nor restarts the hold on *Allow*. An extension not yet allowed
gets one fixed sentence whether a wallet is open (the question shows) or not (it cannot), so the reply tells it
nothing about the program's state. A `monero:` link
hand-off gets one reply, `{"ok":true}`, whatever became of it (locked, a payment being confirmed, a watch-only
wallet). The program tells the user the rest, so a program sending links cannot read which state the program is in
or which kind of wallet is open. A browser gets the same refusal (*busy*) for a payment being confirmed and for a
watch-only wallet. A browser can still tell a wallet that can pay from one that cannot: a watch-only wallet answers
*busy* to every payment request, while a wallet that can pay opens it. While a secure wallet is on screen, a payment
request gets the answer given while another screen covers the wallet (*waiting*), as a request for an address does,
and it waits for the next wallet you open.

### Requests in the program

A `monero:` link, which any program on the computer can send, fills nothing until *Open it* is clicked, even when
Send is empty. A request from a connected browser still opens in an empty form.

A site with an internationalized name is shown in both forms, the ASCII one (`xn--...`) first and the Unicode one
after it in brackets. A name with a label that mixes alphabets (Latin and Cyrillic letters in one label, Latin and
Greek, or Cyrillic and Greek, for example), or with hidden characters, is refused with a message. Latin with Han,
kana or Hangul in one label is accepted (`e家.example`, `日本語example.jp`), as the Unicode restriction levels
(UTS #39, highly restrictive) allow, since Japanese and Korean names mix them and none of those letters looks like
another. The check works on ranges of characters and is
conservative. It does not catch a name written wholly in one alphabet that looks like another: a wholly Cyrillic
name that reads like a Latin one is accepted, and its `xn--` form, shown first, is what gives it away.

A request's own words (a description, a recipient name) are cleaned of anything that changes how text reads (line
breaks, right-to-left overrides, invisible characters) and shown in quotes after where the request came from. A
quotation mark inside the words becomes a plain apostrophe, so it cannot close the program's quote. A request never
replaces a payment being confirmed. One that would replace a form you filled, or a payment that may have gone out
and needs checking, waits behind *Open it* instead. *Open it* also ignores clicks for a moment after it appears, or
after another request replaces the held one, and takes no keyboard focus.

*Review* and *Send now* ignore clicks for a moment after a request lands or the confirmation appears, and again
whenever the window is activated (brought forward by a program, or clicked into). A click timed with another
program raising the window therefore cannot land on *Send now*, *Review* (while an outside request fills the form),
*Open it*, *Share address* or *Allow*. A second launch's activation signal brings the window forward at most every
two seconds. The click that activates the window is ignored when it lands on one of these buttons. This is by
design, because an activation starts the hold and the click that caused it is the one a program would time, so the
first click into a window that was behind another may need repeating. *Send now* also holds again whenever it moves
in the window while the review shows (a callout above it closed, a notice added, the window resized or the review
scrolled), so the second click of a double-click on a close button cannot land on it.

Two things are not done. A guarded button does not require the pointer to rest on it before its click counts, and
the hold does not start when a window that covers Xrypt without taking focus is removed (that removal raises no
activation event, so only your own click into the window, or a program that raises it, starts the holds again). A
same-user program that can raise the window and see your clicks can still try to steer them.

A new receive address is made only after you press *Share address* in the program for that site. A request only
asks. Like *Send now*, *Share address* ignores clicks for a moment after it appears, because the window comes
forward with it, it takes a click and no key presses it, and with Enhanced Security on, input from another program
is dropped. A program on the channel therefore cannot quietly add subaddresses to your vault. The address is
announced across the top of the window with its start and end, at once (in place of the *Let in* notice, where
only a warning already showing stays first, with the address next), and only while the wallet is on screen. The
allowance is for one site (scheme, host and port, so an approval for https://shop.example does not serve
http://shop.example:8443) and one address. It is labeled *Browser* unless *Name browser addresses after the site*
is turned on in Settings, and with that off the vault does not record which sites got addresses.

While the program is locked, the lock screen says only that a request waits, not where it came from, and a request
waits at most 10 minutes. A request that arrived while a profile was open and still waits (behind Settings or
another screen) is dropped when that profile locks, so it never reaches the next profile. Notices built from the open
profile (an address given to a site, a request that was not
opened) are removed when it locks and again when the next profile opens, so neither the lock screen nor the next
profile shows them. Notices about the program itself (its setup, the integrity check, the clipboard) stay.

### Which profile is open

Status does not say the network of the wallet on screen or whether it is watch-only. A new address still carries
its network, so once an address has been given to the browser, a decoy on another network than the real wallet
can be told apart. Keep them on the same network if that matters. The Browser link itself is visible: the installed
extension, the native-host manifests (and, on Windows, their registry keys) and a registered `monero:` handler show
that Xrypt is installed and used with a browser. None of them says whether a vault holds a hidden profile. They
reveal the program, not the decoy.

### Integrity check

At every start, and when the window comes back to the front, the program checks that each browser connection it
set up still leads to it, comparing the exact path it wrote, and that the program file there is still, byte for
byte (SHA-256), the program file as it was read first thing when the program started. A file swapped in before
that moment becomes the reference, and the running file is not locked against renaming, since installers replace
it that way. A file replaced at the same path later is reported too, so restart the program after an update. The file
is read in full at every check, and a size and modification
time that look unchanged are never taken for the same bytes. A connection that leads elsewhere says whether that
program is an identical copy of Xrypt. Release builds are not Authenticode-signed, so there is no signature to
compare, and a file that cannot be read is not reported (the check warns and never blocks). A connection repointed
to another program (to stand in for Xrypt, for example to hand the browser its own "receive" address) brings up a
warning naming that program, and one that was removed is reported once and then forgotten. On Windows the program
also notices when another program created its channel before Xrypt started, and the native host passes the right
to take the foreground only to a server that runs its own program file.

A program running as you can still rewrite those registrations, talk to the channel itself (proposing payments you
must still confirm, or asking for subaddresses you must still allow), or simply read your files and keystrokes. The
Browser link adds nothing such a program could steal, but it can make the browser show an address of its own, by
repointing a registration (the integrity check warns about that), by answering on the channel in Xrypt's place, or by
editing an extension loaded unpacked. Xrypt announces every address it gives the browser with its first and last
characters, so check that, or the Receive tab, before relying on an address the browser shows.

### Which browser, which program

What is allowed for Chrome does not serve Firefox, and the question names the browser that asked. Disconnecting a
browser in Settings ends its questions on screen, and Allow on a question left over for a browser that is no longer
connected records nothing. A connection whose manifest was changed beyond the program it names (another extension
let in, another name or type) is reported as changed, never as a copy of Xrypt. A manifest that gives a key twice
counts as changed, and on Windows a program file named by a share path (`\\server\...`) or on a mapped network
drive is never read for comparison. A path that reaches a share through a linked folder, and a network mount on Linux
and macOS, are not recognized, so such a file is read; the check runs in the background with a time limit. The path
a warning names is shown with any invisible character marked as [U+XXXX], and a long one is shortened in the middle
so its end stays visible. A connection that still leads to this Xrypt but was changed outside it is reported as such,
and connecting the browser
again in Settings restores it.

### What the popup reads

A link pasted into the popup is sent without a site. Only a link found on the page carries that page's address, and
findings are shown only for the page that was actually read. Plain http pages count as being on this computer only
for localhost, names under .localhost, 127.x.x.x and [::1], in the program and the popup alike. The popup leaves out
text it cannot be sure a person sees: hidden or transparent elements, elements faded or filtered to almost nothing,
clipped by any clip-path, inside a box above them that leaves almost nothing of them showing, or fixed outside the
window. It is best effort. Text that its own box cuts short, text covered by another element, masked, turned away by
a 3D transform, blurred or very small is still offered, and so is text the same color as what is behind it. Check
what the popup lists against the page.

## Enhanced Security

Settings, *Enhanced Security* (Windows and Linux, off by default). On Linux it protects memory only, see
[Enhanced Security on Linux](#enhanced-security-on-linux). While it is on, on Windows, the following applies.

- **Screen capture.** The window is left out of screenshots, screen recordings, Windows Recall, and the screen
  sharing and remote-viewing tools that capture the screen (`SetWindowDisplayAffinity` with
  `WDA_EXCLUDEFROMCAPTURE`, the protection VeraCrypt uses; Windows before 10 2004 shows it black instead). When
  Enhanced Security is on as Xrypt starts, menus and lists are drawn inside the window so they share its
  protection. After turning it on in Settings, restart Xrypt for them to be covered. Windows' own file dialogs
  (where to save a backup, for example) are separate windows and are not covered. A camera pointed at the screen
  still sees it, and Microsoft documents this as content protection, not a security boundary.
- **Input.** Only key presses and clicks that Windows reports as coming from a device (or from the system, or from
  an accessibility program Windows trusts with UIAccess, such as its on-screen keyboard) act in Xrypt
  (`GetCurrentInputMessageSource`). Input injected with `SendInput`, and fake window messages posted or sent by
  another program (the way hidden-VNC malware drives a window), are dropped and logged once. Windows documents how
  it labels sent messages but not posted ones, and Xrypt's tests check that injected ones are dropped. Text put into
  a field without a key press (typed characters, pasted text sent as a window message) is refused too, unless
  Windows says it came from a device or it follows a key press from a device within two seconds. A program cannot
  press Enter or click that way. Moves of a pen or a finger that do not come from a device are dropped as well, because
  the same message can carry a press. Microsoft documents the label of injected input for `SendInput` only. How Windows
  labels injected touch and pen input has not been tried. Mouse moves are not dropped, but only moves from a device keep
  the wallet from locking itself when you are away. Windows'
  own file dialogs are separate windows outside this filter: once you open one (to save a seed backup, for
  example), a program can drive it with injected input and choose where the file goes.
- **Accessibility.** The window answers no UI Automation or MSAA requests, so other programs can neither read its
  text (addresses, balances, a seed being shown) nor press its buttons that way.
- **Memory.** Xrypt and the monero-wallet-rpc it starts get an access list that stops other programs of your account
  from opening them to read or write their memory or to start a thread in them, and from changing that list back
  (an "OWNER RIGHTS" entry takes away the owner's implicit right to do so). It closes the common way in, not every
  way. A program running as you can still get code into Xrypt without opening it (a window hook, or through one of
  its threads), a program that opened Xrypt before the list was applied keeps its access, and programs running as an
  administrator or with the debug privilege are not stopped at all. The published program also ignores
  `DOTNET_STARTUP_HOOKS`, which any program can set for your account. The access list does not cover the .NET
  runtime's own doors, the diagnostics port and the profiler variables (see [Memory](#memory)).
- **Hidden desktops.** Xrypt refuses to start (exit code 4, a line in the log) on a desktop other than the one you see
  (`WinSta0\Default`), because hidden-VNC malware starts its programs on a desktop of its own.

### Costs and the way back

Screen readers, voice control, password-manager auto-type and remote-control tools cannot operate Xrypt while
Enhanced Security is on. Turning it on asks for one click within the next 20 seconds. If the click does not get
through (an input device Windows does not report as one), Enhanced Security turns itself off again, and it is kept
on only once *Leave it on* is clicked. If Xrypt closes first, it starts without the setting and says so. If it stops
accepting your input later (a remote-control tool, a software KVM or a key remapper, for example), Xrypt says so
after a few ignored presses. Close Xrypt from the taskbar and start it once with `Xrypt.exe --no-enhanced-security`,
or set `"EnhancedSecurity": false` in `settings.json` in Xrypt's data folder while it is closed. Uninstalling keeps
the settings, so reinstalling does not turn it off. Turning it off applies at once to the window, while the memory
protection stays until the program restarts. Turning it on, and every later start with it on, reports which parts
Windows refused, if any, and a wallet backend whose memory Windows refused to protect is reported when it starts.
A green border around the window shows that it is on, not that every part of it works.

Turning it off in Settings takes a password of the vault: with a wallet open, the password that opened it, and from
the lock screen, the one Settings took before they opened (either password, with the same wording for both). That
check writes nothing, so a duress password typed there does not fire its wipe (unlocking with it still does). The
ways back when your own input does not get through take no password: the automatic turn-off after 20 seconds
without your click, `--no-enhanced-security`, and `settings.json`. With no vault yet, there is no password to ask
for.

### What it is not

The setting lives in `settings.json`, which a program running as you can change before the program starts, so the
password stops someone at the keyboard and not such a program. That program can also replace Xrypt's files
(including the libraries .NET unpacks into the temporary folder when Xrypt starts), make Windows load its own code
into Xrypt, read the vault file and log your password. A temporary folder that other accounts can write, such as
`TEMP=C:\Temp`, lets one of them plant those libraries too, so keep the temporary folder in your profile. Such a
program can also use the Browser link's channel to put a payment in the Send form, which is why every payment
waits for your click on *Send now*. Without Enhanced Security any pointer move or key press over the window,
including one another program makes, keeps the wallet from locking itself when you are away; with it, messages
Windows labels as coming from the system count too. A program that injects a modifier or lock key (Shift, Ctrl,
Caps Lock) has the injected press dropped, but Windows may still change its keyboard state, which then shapes the
characters your own key presses produce. Only Xrypt's own calls into Windows look for system libraries in the
system folder alone; the libraries it ships with (the window toolkit and the font and drawing engines) use the
default Windows search order, which starts with the program folder, so install Xrypt only in a folder no other
account can write. Enhanced Security takes away the easy ways common malware watches and drives a wallet. It
cannot make an infected computer safe.

### Enhanced Security on Linux

Without it, a program running as you can read the memory of Xrypt and of monero-wallet-rpc, seeds included. Where
`kernel.yama.ptrace_scope` is 0 it does so directly (`/proc/<pid>/mem`, `ptrace`, `process_vm_readv`). Where it is 1,
the default of Ubuntu and others, only a program that started Xrypt can, but any program running as you still gets a
full dump of Xrypt, or its own library loaded into it, through the .NET diagnostics port. With it on:

- **Xrypt** starts itself again with the diagnostics port closed (`DOTNET_EnableDiagnostics=0`, which also turns the
  profiler variables off), takes back a permission to trace it that something in the first start may have given and left
  behind (`PR_SET_PTRACER`), and then marks itself non-dumpable (`PR_SET_DUMPABLE`) before anything secret is in memory.
  The kernel then refuses all of the above to every program but root, the one that started Xrypt included.
- **monero-wallet-rpc** runs from a sealed copy in memory (`memfd`) that may be run and not read (mode `0100`). The kernel
  starts such a program non-dumpable, so it is closed from its first instruction. Its configuration, with the login, is
  handed over in the same way and never written to a file.
- **File dialogs** are drawn by Xrypt itself. The desktop portal refuses a program whose `/proc` files it cannot read,
  and the GTK dialog would load the modules named in your GTK settings into Xrypt, which any program running as you
  can write.
- **The Browser link** and `monero:` links go through a second Xrypt process (see
  [Browser link](#browser-link)).

It takes effect at the next start, after Settings are saved. If the Browser link does not work, Xrypt says so in a notice at
start and goes on. If Xrypt finds that it is not closed, because the system refuses or because it runs in a container of your own
account (see below), it opens no wallet and the notice says so. Everything else still works, so you can turn the setting off in
Settings and restart Xrypt. Started with `--no-enhanced-security`, Xrypt turns it off itself.

A wallet backend that cannot be closed is not used, and the wallet does not open: a backend that is a script, one on a
system that runs no file in memory (`vm.memfd_noexec=2`), one started by root, or one that another program stopped while it
started. Such a program can keep wallets from opening, but gets no seed. The same goes for a system that hides processes
(`/proc` mounted with `hidepid`), because Xrypt cannot see there whether the backend is closed and whether something traces
it. With your account in the group that the `gid=` option of that mount names, it can.

The kernel gives the account that makes a user namespace every right over the programs in it. In a container or sandbox that
your own account made (rootless podman, toolbox, distrobox, many sandboxes made with bubblewrap), programs of your account
outside it can therefore read everything inside, closed or not. Xrypt asks the kernel whose namespace it runs in, and what it
cannot find out counts as not closed. A container that root of the computer made (LXD, for example) keeps those programs out,
and Xrypt works in it. The owner of such a container has no id inside it, which is how Xrypt tells it. A container that an
ordinary account started without giving itself an id inside (LXC without root, podman with `--userns=nomap`) looks the same, so
do not rely on the setting there.

It does not stop:

- root, or a program that can become root;
- a program that changed something before Xrypt started: its files, its settings, or the environment and the
  configuration files from which the system's libraries load code (`LD_PRELOAD`, for example);
- a program that got into Xrypt in the moment between its start and its closing itself, for example as a debugger or by
  opening its memory. It keeps that access. Until Xrypt has started itself again its diagnostics port is open, so any
  program running as you can get in then, whatever `ptrace_scope` says. A library loaded that way that keeps working against
  Xrypt until the restart, by giving the permission to trace it again and again, for example, is not stopped by taking the
  permission back. `DOTNET_EnableDiagnostics=0` in the environment
  of your account closes that way in, because Xrypt then starts with the port closed. What is left is the time until
  Xrypt closes itself, in which only a program that started it can open its memory where `ptrace_scope` is 1.
  Xrypt reports a debugger that is still attached, and cannot see the rest. The backend has no such moment;
- anything about the screen and the keyboard. On X11 any program can read the window, record keys and send keys and
  clicks. In a Wayland session Xrypt runs as an X11 program through XWayland, so other X11 programs can still do so.
  Programs can also read its text through the accessibility service. Settings says which kind of session it is;
- reading what tor holds. The built-in tor is not closed. It has no wallet secret.

This was measured on one Linux kernel (6.18, in WSL2) as an ordinary user, with `ptrace_scope` 0 and 1, and with
xdg-desktop-portal 1.18.4 run on its own. It has not been tried on a full GNOME or KDE desktop. Containers were tried as user
namespaces with the id maps that podman and LXD write, not with those programs.

macOS has no such setting.

## Before you trust it with real funds

Xrypt is an unaudited beta: use it on mainnet only with an amount you can afford to lose, after a full run on
stagenet, until it has had an independent audit. The other documents point here for that rule.

1. Until the cryptographic core and the duress logic have been audited independently, keep in it only what you can
   afford to lose.
2. Test the full send and receive flow on stagenet first.
3. Keep an offline backup of every 25-word seed. The vault is a convenience layer, and the seed is the source of
   truth.
4. Run the program on full-disk encryption.

## Reporting a vulnerability

Do not open a public issue for a security bug, because public disclosure before a fix puts every user at risk.

Report it privately through a GitHub private security advisory on this repository (Security, Report a
vulnerability). Include what you found, how to reproduce it, and the possible impact. There is no bug bounty, but
credit is given, if you want it, once a fix is released. Allow a reasonable time for a fix before any public
disclosure.

The areas that matter most are the vault format and its use of Argon2id and AES-256-GCM, the two-slot duress design
(whether the real slot can be told from the decoy, including by someone holding the duress password), the
irreversible wipe-on-duress path, the local RPC authentication and port-ownership check, and how long seeds and
passwords persist in process memory.
