# Release checklist

Xrypt has one maintainer, so a release usually has no second reviewer. Instead of claiming one, each release carries a
written record of what was looked at, what was not, and who looked. It is a self-review. **It is not an independent
audit**, and filling it in does not make one ([AUDIT-SCOPE.md](AUDIT-SCOPE.md) is what an auditor would be given).

Records are in [reviews/](reviews/), one per release, named after the version: `reviews/1.0.10.md`. They start with
1.0.10. Version 1.0.9 and earlier were released without one, and none is written after the fact.

## When

A unit test (`ReleasePinsTests`) reads the version in `Directory.Build.props` and fails while `reviews/<version>.md` is
missing, has another version in its title, has a section missing or empty, or still says `TO FILL`. So the record is
filled when the version is raised, before the release commit. A change that keeps the version needs nothing.

## Steps

1. Copy the template below to `docs/reviews/<version>.md`, with the version in the title.
2. Read what changed since the last release, area by area: `git diff v<previous>..HEAD`.
3. Fill every section. "No change" is an answer. Say who did the reviewing: a person, or `automated review only` when
   no person read the change.
4. Run the gate and write down what ran and how it ended: `./build.sh` (locked restore, build with warnings as errors,
   unit tests), and what else applies of the chain, end-to-end, screen and extension checks
   ([STAGENET-TESTING.md](../STAGENET-TESTING.md)). Write what did not run under *Not tested*.
5. Commit the record with the version change.
6. Release as [RELEASE.md](../RELEASE.md) describes. CI runs on the commit that holds the record only after it is
   pushed, so the record cannot state that result; the release workflow refuses to draft until CI passed.

## Template

A section is filled when it holds text outside `<!-- -->` comments and no `TO FILL`.

```markdown
# Self-review record: 1.2.3

This is a self-review by the maintainer, not an independent audit.

## Commit reviewed
TO FILL
<!-- The last commit read, and the previous release it was compared with. -->

## Reviewed by
TO FILL
<!-- A person's name or handle, or "automated review only". Say what each did if both. -->

## Vault format
TO FILL
<!-- src/Xrypt.Engine/Vault: layout, profile fields and their defaults, whether the previous release still reads it. -->

## Keys
TO FILL
<!-- Password hashing and key derivation, seed and key handling, memory erasure, the release signing key. -->

## Network
TO FILL
<!-- What connects where, certificate checks and pins, Tor and proxies, the Browser link, any new destination. -->

## Installers
TO FILL
<!-- installer/, publish-linux.sh, publish-windows.ps1: files and registry keys written, what uninstalling removes. -->

## Release workflow
TO FILL
<!-- .github/workflows/ and tools/: gates, permissions, pinned actions, the SDK image, what gets signed and by whom. -->

## Dependencies
TO FILL
<!-- Changes to packages.lock.json files, the SDK, runtime pack pins, pinned actions and the build image. -->

## Not tested
TO FILL
<!-- Platforms, paths and cases that were changed or matter and were not exercised. -->

## Gate result
TO FILL
<!-- Commands run, on which system, with their results. -->

## CI result
TO FILL
<!-- The last CI run seen, with its commit, or "none seen before this record was written". -->
```
