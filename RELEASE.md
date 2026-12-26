# Building a release

A release of Xrypt is a single self-contained executable per platform. It bundles the .NET runtime and every
library, so it runs on a computer with no .NET installed. Building one requires the .NET 10 SDK.

## Windows

The SDK is already present if Visual Studio builds the project. `dotnet --version` should print `10.x`.

From the repository root (the folder that holds `Xrypt.sln`), in PowerShell:

```powershell
./publish-windows.ps1
```

The script runs the equivalent of:

```powershell
dotnet publish src/Xrypt.App/Xrypt.App.csproj `
    -c Release -r win-x64 -p:PublishSingleFile=true -p:SelfContained=true `
    -o release/win-x64
```

The result is `release/win-x64/Xrypt.exe`, one file of roughly 70 to 90 MB, since it contains the whole runtime. It
carries the program icon, can be copied anywhere, and needs nothing else installed. The first start can take a
moment, because a single-file program unpacks its native libraries to a temporary folder once.

This builds a program that runs, but not the bytes of the released `Xrypt.exe`, which is built on Linux; for that, see
[Reproducible archives and installers](#reproducible-archives-and-installers).

## Windows installers

Both installers are in the repository: `installer/Xrypt.iss` (Inno Setup 6, the setup program) and
`installer/Xrypt.wxs` (WiX Toolset 3, the `.msi`). `tools/build-installers.ps1` builds both from a `win-x64` zip that holds
`Xrypt.exe` and the five documents:

```powershell
Compress-Archive release\win-x64\* Xrypt-dev-win-x64.zip
.\tools\build-installers.ps1 -Zip Xrypt-dev-win-x64.zip -OutputDir dist
```

The release workflow builds them with the same script and test-installs both. A silent per-user install must put the exact
published exe in place, and uninstalling must remove it again.

## Linux and macOS

On Linux:

```bash
./publish-linux.sh          # writes release/linux-x64/Xrypt
```

This builds a program that runs, but not the bytes of the released archive; for that, see
[Reproducible archives and installers](#reproducible-archives-and-installers).

On macOS, publish with `-r osx-x64` (Intel) or `-r osx-arm64` (Apple Silicon). The program is
not signed with an Apple certificate or notarized, so macOS refuses to open it the first time. After that first try,
allow it under System Settings, Privacy & Security, with Open Anyway. On macOS 14 and earlier, a right-click and Open
also works.

`SelfContained` and `PublishSingleFile` apply only when publishing (`_IsPublishing`), so a plain
`dotnet publish -r <rid>` produces the single file while ordinary builds stay framework-dependent. Publishing writes
no symbol files. Source paths in compiler output are mapped to `/src/`, except in a CI build of a git checkout, where
the SDK maps them to `/_/`.

## Reproducible archives and installers

From 1.1.0 every download of a release except the Browser link packages can be built again and compared byte for byte: the
Linux and macOS archives, the Windows zip, and the two installers made from that zip. 1.0.10 can be rebuilt for Linux only
(its own RELEASE.md says how), and earlier releases not at all.

**The archives.** `tools/repro-build.sh` builds all three on Linux, and the release uses it too. It takes the committed files
of one commit (no `.git` folder, nothing an earlier build left), builds them inside Microsoft's .NET SDK image named by its
digest, publishes with `tools/publish-release.sh` (locked restore, pinned runtime packs) and packs with
`tools/pack-release.sh`. The .NET SDK writes the Windows program there, with its icon, version information and manifest, and
signs the macOS one as it does on a Mac.

To check a published archive you need git, Docker on an x64 Linux computer and access to nuget.org and mcr.microsoft.com.
Verify the download first (README.md, Verify a download), then:

```bash
git clone https://github.com/Xrypt-Wallet/Xrypt-Wallet && cd Xrypt-Wallet
git checkout <tag>
bash tools/verify-reproducible.sh ~/Downloads/Xrypt-<tag>-win-x64.zip      # or -linux-x64.tar.gz, or -osx-arm64.tar.gz
```

It rebuilds the archive and says `identical` and the SHA-256, or names each file that differs.

**The installers.** `tools/build-installers.ps1` wraps the `Xrypt.exe` of the zip and compiles nothing, so check the zip
first, as above. Then, on Windows, with git and the versions of Inno Setup and WiX Toolset that the release notes name, in a
checkout of the tag:

```powershell
.\tools\build-installers.ps1 -Zip Xrypt-<tag>-win-x64.zip -OutputDir rebuilt
```

It prints the SHA-256 of both, to compare with `SHA256SUMS`. Another version of a tool writes other bytes.

**What a match says.** The published file came from that commit with these inputs. It does not say that the SDK image, the
NuGet packages, the installer tools or the source are honest.

**What has been compared.** On one x64 computer, two builds of one commit gave byte-identical archives for each platform, with
the second build in another folder, on 2 processors instead of 28 and with the clock three days ahead. The Linux archive of
1.0.10, built on GitHub, came out byte-identical on that computer too. Two builds of the installers from one zip, from two
folders, were identical as well. CI makes these comparisons on every push, the installers also in another time zone (jobs
*Reproducible archive* and *Reproducible installers*), and a release is not drafted unless they passed.

**What made earlier builds differ**, so that a change does not bring it back:

- The archive recorded the time of each build for every file. The packing script writes the commit's time, a fixed
  order, owner 0, fixed modes (they followed the umask before) and a gzip header without name or time. The zip holds no
  modes and no extra fields.
- A `.git` folder changed the program: the SDK then maps source paths to `/_/` instead of `/src/`, and the paths decide
  names the compiler generates. The build takes the committed files without it.
- A test build left an `Xrypt.Engine.dll` that the publish reused, with a reference to a symbol file that does not ship.
  The build starts from a clean tree, so its program holds the assembly the publish itself built.
- The Windows program was built on Windows. There, two JSON files inside it end their lines another way, and one of them,
  the list of libraries, names the version of a native graphics library that the SDK on Linux writes as `0.0.0.0`.
- Both installers store the local time of each file. The script gives the files the wall clock that the commit's time has
  in UTC, whatever the time zone of the computer.
- WiX makes the product code and the package code of an `.msi` random and writes the current time into it. The script
  makes both codes from a hash of what goes into the package, so another content always has other codes, and writes the
  commit's time.

**Raising the SDK** also needs the new image: `docker pull mcr.microsoft.com/dotnet/sdk:<version>-noble`, read its digest
with `docker images --digests mcr.microsoft.com/dotnet/sdk` and change `IMAGE=` in `tools/repro-build.sh`. A unit test
fails while the image's version differs from `global.json`.

## Signing

An unsigned `.exe` triggers SmartScreen ("Windows protected your PC") on other computers. For personal use, choose
More info and then Run anyway. To distribute without that warning, sign the binary with a code-signing certificate
(`signtool sign /fd SHA256 ...`). This matters more for a wallet than for most programs, because users trust the
binary with their keys.

## Signing the checksums

Each release's `SHA256SUMS` is signed with the Xrypt release key, and the signature is published beside it as
`SHA256SUMS.asc`. The maintainer signs on their own computer. The private key never reaches GitHub, CI or the
repository, and the release workflow never signs. The repository holds the public key
(`release-key/xrypt-releases.asc`) and its fingerprint (`release-key/FINGERPRINT`, the single source of truth), and
README.md, SECURITY.md and this file print the fingerprint:

<!-- release-key:fingerprint -->
`DAC9 500A 34EC 7965 EBB4 7103 8793 4873 8A34 0FFE`
<!-- /release-key:fingerprint -->

**The key, once.** With GnuPG 2.2 or later (Gpg4win on Windows), make one Ed25519 key that certifies and signs, with
the user ID `Xrypt releases` (no name, email or comment) and an expiry two years ahead, then export its public half and
install it:

```bash
gpg --quick-generate-key "Xrypt releases" ed25519 cert,sign 2y
gpg --armor --output xrypt-releases.asc --export "Xrypt releases"
bash tools/set-release-key.sh xrypt-releases.asc
```

Give the key a long random passphrase, and keep an offline backup of the secret key and of the revocation certificate
that gpg writes (`openpgp-revocs.d/<fingerprint>.rev`) on encrypted media in two places. `tools/set-release-key.sh`
checks the key (one primary key, public only, that user ID, able to sign, not expired, not revoked), writes
`release-key/` and rewrites the three fingerprint blocks, or changes nothing. Commit `release-key/` and the three
documents and let CI pass. The unit tests fail when the blocks and `FINGERPRINT` disagree, when the key file is not
that one public key, or when any file in the repository looks like a secret key.

**Each release.** After the workflow has made the draft:

1. Download `SHA256SUMS` and the release's files from the draft into an empty folder (a draft's files need
   `gh release download` or the API, not the public link) and check them with `sha256sum -c SHA256SUMS`.
2. Sign the list: `gpg --local-user <fingerprint>! --armor --detach-sign --output SHA256SUMS.asc SHA256SUMS`.
3. Check it as the workflow will: `bash tools/verify-release-signature.sh <folder> <tag>` prints `OK`, or why not. With the
   tag, a signed list of another version is refused.
4. Upload `SHA256SUMS.asc` to the draft.
5. Download every file of the draft again into a new folder and run
   `bash tools/verify-release-signature.sh --files <folder> <tag>`, so what is published is what was checked. It also
   checks each file against `SHA256SUMS` and refuses a folder that holds anything else or lacks a listed file.
6. Run the Release workflow by hand from the default branch, at the commit the draft was built from, with `version`
   set to the draft's tag and `check_draft` ticked. It builds nothing and changes nothing. It fails, in red, when the
   run's commit is not on the default branch, when there is not exactly one draft for that tag, when the draft was
   built from another commit (the check uses this commit's `release-key/` and verify script), or when the draft has
   no `SHA256SUMS.asc` or one that does not verify over `SHA256SUMS` with the pinned key, or when that list
   names another version's files. It checks nothing else: that the draft's files match `SHA256SUMS` is step 5's check.

**Rule: the signature is verified before the Publish button.** Press Publish only when step 5 printed `OK` and the
`draft-signature` job of step 6 passed. The workflow never offers or presses Publish, and a draft without a verified
`SHA256SUMS.asc` is not ready, whatever else it holds.

**Expiry.** Before the key expires, extend it (`gpg --quick-set-expire <fingerprint> 2y`), export the public key
again, run `tools/set-release-key.sh` with it and commit. The fingerprint does not change, so only
`release-key/xrypt-releases.asc` does. Once the key has expired, the check reports every signature made with it as
made by an expired key, the old ones included, and the plan job refuses a draft. It warns from 90 days before.

**If the key is lost or exposed,** revoke it: import its revocation certificate, export the key again and publish
that revoked key with the next release notes. Then make a new key, install it with `tools/set-release-key.sh` (which
refuses a revoked key), and say so in the next release notes and in README.md.

## Before a release: the self-review record

Each release from 1.0.10 carries a record of what was reviewed, by whom, and what was not tested, in
`docs/reviews/<version>.md` ([docs/RELEASE-CHECKLIST.md](docs/RELEASE-CHECKLIST.md)). A unit test fails while the
record of the version in `Directory.Build.props` is missing or has an unfilled section, so the release workflow's test
step stops too. It is a self-review by the maintainer, not an independent audit.

## Before a release: the public node list

`src/Xrypt.App/RemoteNodes.cs` bundles public nodes. Each entry records in `Source` where its address was confirmed and
the date. Before every release, check each entry again and update the date:

- It still answers `get_info` on its network by its own transport: `http://` and `https://` with `curl`, an `.onion`
  node through Tor (`curl --socks5-hostname 127.0.0.1:9050`). `https://` entries must still show a certificate a public
  authority vouches for.
- The address is still the one its operator publishes on the page or repository named in `Source` (open the page, do not
  rely on memory), and an `.onion` entry is still listed there by the operator.
- Remove an entry that fails, and any whose operator no longer lists it. An entry is added only from such a source, never
  from a search result or a third-party list.
- The screen checks `CheckNodePresets` and `CheckNodePicker` keep the order (`.onion`, `https://`, then plain http) and
  the transport of each entry honest.

## Maturity

A packaged `.exe` looks finished, but packaging changes nothing about the code's maturity.

- Xrypt is an unaudited beta: use it on mainnet only with an amount you can afford to lose, after a full run on
  stagenet, until it has had an independent audit (see
  [SECURITY.md](SECURITY.md#before-you-trust-it-with-real-funds)). An audit is the step before that limit goes.
- Exercise the full flow on stagenet before mainnet ([STAGENET-TESTING.md](STAGENET-TESTING.md)).
- The package does not include `monero-wallet-rpc`, by design. Whoever runs it points Settings at their own verified
  `monero-wallet-rpc` (see [SETUP-MONERO-RPC.md](SETUP-MONERO-RPC.md)) or uses the in-program Download & install,
  which fetches the official build and checks Monero's signature and checksum first. The program never ships someone
  else's key-handling binary.
- Back up every seed independently of the program.

## Versions

The version is set in `src/Xrypt.App/Xrypt.App.csproj`. `<ReleaseVersion>` is the name the tag, the archives,
Settings and the Browser link use. Beside it, `<Version>` (SemVer) and `<FileVersion>` (numeric, four fields,
also the MSI's version) carry the same release in the forms .NET and Windows need, so change all three together,
with the `<Version>` in `Directory.Build.props` (every other assembly) and the `assemblyIdentity` version in
`src/Xrypt.App/app.manifest` (the four-field form).
For a release `1.0.0`, `<ReleaseVersion>` and `<Version>` are `1.0.0` and `<FileVersion>` is `1.0.0.0`. The
Browser link's manifests take their version from `<ReleaseVersion>` when `extension/build.mjs` runs. Every other
assembly takes its version and metadata from `Directory.Build.props`.

## Automated releases

`.github/workflows/release.yml` runs the unit tests, then builds single-file self-contained executables for
`win-x64`, `linux-x64` and `osx-arm64` on Linux, inside the pinned SDK image (see [Reproducible archives and
installers](#reproducible-archives-and-installers)). A Windows job then makes two installers from the zip:
`Xrypt-<tag>-win-x64-setup.exe` (Inno Setup, from `installer/Xrypt.iss`) and `Xrypt-<tag>-win-x64.msi` (WiX Toolset 3,
from `installer/Xrypt.wxs`). `<tag>` is the release tag, so the Windows archive of 1.0.0 is `Xrypt-v1.0.0-win-x64.zip`.
Each installer is checked in the same job. A silent per-user install must put the exact published exe in place, and
uninstalling must remove it again, together with a `monero:` link handler pointing at it. Each archive holds the
executable plus `README.md`, `SECURITY.md`, `CHANGELOG.md`, `LICENSE` and `THIRD-PARTY-NOTICES.md`. The
Browser link is packaged for Chrome and Firefox (`Xrypt-<tag>-browser-chrome.zip` and `...-browser-firefox.zip`, from
`extension/`). Everything is attached, with a `SHA256SUMS` file, to a draft release for review and publishing. There
are two ways to start the workflow.

- Push a tag such as `v1.0.0`. The tag is then there before the draft, so Publish creates none and starts no run: after
  Publish, re-run all jobs of the tag's run (Actions, Release), which finds the release and checks its signature.
- Run it by hand (no git needed) from GitHub, Actions, Release, Run workflow, with `version` set to `v1.0.0`. The draft
  targets the commit the run started from (normally `main`). GitHub creates the tag only when Publish is pressed on
  the draft, and the workflow never creates or moves a tag. A run without a version only builds (a dry run) and
  publishes nothing.

Before building, the workflow stops if the version is not `vX.Y.Z`, optionally followed by a `-suffix`, if it does
not match `<ReleaseVersion>` in `Xrypt.App.csproj` (or `<Version>` when there is no `<ReleaseVersion>`), if
`CHANGELOG.md` has no `## <version>` section, if a release already exists for it (draft or published), if a tag of
that name already exists on another commit, or unless CI has finished and passed on the commit (the unit tests on
Linux and Windows, the integration and headless end-to-end suites, the screen checks, the extension and the
matching builds of each archive and of the installers; the macOS jobs count when they ran). A commit can have several CI runs (its
branch, a pull request, `main`), and all of them count: one still going, or a job that failed in one of them, stops the
release even when another run passed. A macOS job stops it only when it failed, not while it runs or waits for a machine. Wait for CI, or re-run the failed jobs, which replaces their result, and run again. After building, it starts the Linux package once (`--remove-registrations` under a throwaway home), runs the Windows
end-to-end test (`e2e-windows.yml`) on the very `win-x64` zip it built, and drafts
nothing if that test fails. The release notes are a warning header followed by that CHANGELOG section. A version with
a hyphen (`-rc.1`, for example) is marked as a pre-release, so it never shows as the repository's latest release. The
binaries are unsigned until a code-signing certificate is added to the workflow.

A draft is made only when the release key is published ([Signing the checksums](#signing-the-checksums)). The plan
job stops with "No release key is published yet" while `release-key/FINGERPRINT` is not a fingerprint (it says
`PENDING` until the key exists), and otherwise requires `release-key/xrypt-releases.asc` to be one public key, not
expired, with the user ID `Xrypt releases` and that primary fingerprint. It warns when the key expires within 90
days. The workflow never signs: the seven-file check is unchanged, and the maintainer adds `SHA256SUMS.asc` to the
draft. The warning header of the release notes says that the files are unsigned and `SHA256SUMS` is signed, names
`SHA256SUMS.asc`, prints the key's fingerprint from `release-key/FINGERPRINT`, and points to README.md, Verify a
download.

The commit being released must be on the default branch, and the plan job stops otherwise. A draft built from a
different commit than the one a new run starts from is an error, not a no-op, so delete that draft or run again from
its commit. The plan job's read-only token may not see drafts, so the release job, which can, checks again just
before it drafts and fails if a release of that tag exists. The release job also checks that it holds exactly the
seven expected files, and the release notes name the SDK, Inno Setup and WiX versions that built them (the runner
image decides the installer tools; the pinned versions are installed only where the image has none). It attests the
files it attaches (who built them, from which commit and run) when GitHub can store an attestation for the
repository, and the release notes say so. Check one with `gh attestation verify <file> --repo <owner>/<repo>`, which
tells you what a `SHA256SUMS` made in the same run cannot. The Apple Silicon package is signed (ad hoc) by the SDK
on Linux. `tools/check-mac-signature.sh` checks that signature, and the program is not started on a Mac before it ships.

The SDK the release is built with is exactly the one `global.json` names. Every workflow reads it from there, no newer
patch is taken, and Dependabot proposes the next one. Raising it is a reviewed change, because the runtime packs inside
the exe come with it, and the SDK image the archives are built in changes with it. Those packs (the .NET runtime and apphost for each platform) are not in any lock file, so
`tools/runtime-packs.sh` holds them to the hashes in `tools/runtime-packs.sha512`. The SDK carries its own copy of the
apphost pack for the system it runs on, and a publish for that system takes the host stub from it, so the check also
downloads that pack and requires the SDK's `singlefilehost` and `apphost` to equal the pinned package's (it needs
`unzip`, Python or Perl). The pack's other files never reach a published program, and the macOS SDK's `libnethost.dylib` differs
from the NuGet copy, so they are not compared. After publishing, `tools/runtime-packs.sh locks` fails if the publish
restore added any package to a lock file beyond the single-file analyzer tasks.
It compares package names only, since the locked restore that runs first (`dotnet restore Xrypt.sln --locked-mode`)
has already held every version and content hash to the committed lock files. CI checks all this on every push and
the release after publishing, so a pack that is not the pinned one stops the release. After raising the SDK in
`global.json`, run `bash tools/runtime-packs.sh update` and review the new hashes in the same change. The script needs
`openssl`, which is present on the GitHub runners and in Git for Windows.

A manual run with `check_draft` and the draft's `version` only checks the draft, and the plan job builds and drafts
nothing in such a run. Its `draft-signature` job (which asks for write access, because only an account with push access
sees a draft and its files; it changes nothing) fetches `SHA256SUMS` and `SHA256SUMS.asc` from the draft and runs
`tools/verify-release-signature.sh` on them, and fails visibly when the signature is missing, does not verify or covers
the list of another version. It
runs only from a commit on the default branch, and only when the draft's `target_commitish` is that commit, because
it trusts that commit's `release-key/` and verify script. It is the last check before Publish ([Signing the
checksums](#signing-the-checksums), step 6). `check_draft` without a `version` is an error, and so is a manual run
from a tag whose `version` names another tag.

Publishing a draft creates its tag, which starts the workflow again (unless the release was started by pushing the tag:
then re-run the tag's run by hand). That run finds the existing release and builds
nothing. Its `signature` job (read-only) downloads `SHA256SUMS` and `SHA256SUMS.asc` from the published release,
three tries 20 seconds apart, and runs `tools/verify-release-signature.sh` on them. It cannot undo a publish, but it
turns red when the signature is missing, bad or not made by the pinned key; say so on the release page if it does.
While a draft exists, do not also push the tag by hand, since the tag would point wherever it was pushed and
not necessarily at the commit that was built.

Before releasing, let CI finish on the commit being released (the workflow refuses otherwise) and check that
`CHANGELOG.md` has a section for the version.

## Browser extension identity

Ship the Chrome Web Store ID only after verifying the published listing. If someone else claims
`bridge@xrypt.invalid` on Firefox Add-ons, block the extension release until ownership is resolved.
