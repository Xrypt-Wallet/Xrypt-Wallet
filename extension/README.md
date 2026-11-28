# Xrypt Browser link (browser extension)

The Chrome and Firefox extension passes payment requests to Xrypt and asks it for receive addresses. It
holds no keys and stores nothing. Its behavior, installation, protocol and threat model are described in
[docs/BROWSER-LINK.md](../docs/BROWSER-LINK.md).

```
src/        the extension (Manifest V3, plain JavaScript, no dependencies, readable without a build step)
build.mjs   writes dist/chrome and dist/firefox, and with --zip also reproducible zips
test/       unit tests: node --test extension/test/*.test.mjs
```

`node extension/build.mjs` requires Node 20 or later. The manifest version is taken from the desktop app's
`ReleaseVersion`, and the build stops when the extension ids it produces are not the ones the app allows.
