// Builds the Xrypt Browser link extension for Chrome and Firefox from extension/src without dependencies.
//
//   node extension/build.mjs                    -> extension/dist/chrome and extension/dist/firefox
//   node extension/build.mjs --zip <dir> --name <prefix>
//                                               -> also <dir>/<prefix>-chrome.zip and <prefix>-firefox.zip
//
// The version is taken from the desktop app (ReleaseVersion in Xrypt.App.csproj), so the extension always
// ships with the app it talks to. The build stops when the extension ids it produces are not the ones the
// app allows (BrowserRegistration.cs), because such an extension would be refused by the app. Zip entries are
// stored uncompressed with fixed dates, so the same sources always give the same bytes.
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const src = join(here, "src");
const dist = join(here, "dist");

const FIREFOX_ID = "bridge@xrypt.invalid";

// The exact list of shipped files; anything else in src/ (an editor backup, a stray script) stays out.
const SHIPPED = ["background.js", "shared.js", "popup.html", "popup.js", "popup.css",
  "icons/icon16.png", "icons/icon32.png", "icons/icon48.png", "icons/icon128.png"];

function fail(message) {
  console.error("build: " + message);
  process.exit(1);
}

// Maps a release to a manifest version: "0.1.0-rc.1" gives "0.1.0".
export function manifestVersion(release) {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/.exec(release);
  if (!m) {
    fail(`ReleaseVersion "${release}" is not a version this build can read`);
  }

  return `${Number(m[1])}.${Number(m[2])}.${Number(m[3])}`;
}

// Computes Chrome's id for an unpacked or self-hosted extension: the first 128 bits of the SHA-256 of its
// public key, written with the letters a to p.
export function chromeIdFromKey(base64Key) {
  const digest = createHash("sha256").update(Buffer.from(base64Key, "base64")).digest();
  return Array.from(digest.subarray(0, 16), (b) => String.fromCharCode(97 + (b >> 4)) + String.fromCharCode(97 + (b & 15))).join("");
}

function releaseVersion() {
  const csproj = readFileSync(join(repo, "src", "Xrypt.App", "Xrypt.App.csproj"), "utf8");
  const m = /<ReleaseVersion>([^<]+)<\/ReleaseVersion>/.exec(csproj);
  if (!m) {
    fail("no <ReleaseVersion> in Xrypt.App.csproj");
  }

  return m[1].trim();
}

function allowedIds() {
  const cs = readFileSync(join(repo, "src", "Xrypt.Engine", "Browser", "BrowserRegistration.cs"), "utf8");
  const chrome = /ChromeExtensionIds = \[([^\]]*)\]/.exec(cs);
  const firefox = /FirefoxExtensionIds = \[([^\]]*)\]/.exec(cs);
  const ids = (m) => (m ? [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]) : []);
  return { chrome: ids(chrome), firefox: ids(firefox) };
}

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : [path];
  });
}

// A minimal deterministic zip writer using method 0 (stored).

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return c >>> 0;
});

function crc32(buffer) {
  let c = 0xffffffff;
  for (const byte of buffer) {
    c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function zip(root, out) {
  const entries = files(root).map((path) => ({ name: relative(root, path).split("\\").join("/"), data: readFileSync(path) }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const DOS_DATE = 0x0021; // 1980-01-01, fixed so that a rebuild gives identical bytes
  const parts = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, "utf8");
    const crc = crc32(e.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(e.data.length, 18);
    local.writeUInt32LE(e.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    parts.push(local, name, e.data);

    const header = Buffer.alloc(46);
    header.writeUInt32LE(0x02014b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(20, 6);
    header.writeUInt16LE(0x0800, 8);
    header.writeUInt16LE(0, 10);
    header.writeUInt16LE(0, 12);
    header.writeUInt16LE(DOS_DATE, 14);
    header.writeUInt32LE(crc, 16);
    header.writeUInt32LE(e.data.length, 20);
    header.writeUInt32LE(e.data.length, 24);
    header.writeUInt16LE(name.length, 28);
    header.writeUInt32LE(offset, 42);
    central.push(header, name);
    offset += local.length + name.length + e.data.length;
  }

  const centralBytes = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralBytes.length, 12);
  end.writeUInt32LE(offset, 16);
  writeFileSync(out, Buffer.concat([...parts, centralBytes, end]));
}

// The Chrome and Firefox builds.

export function build() {
  const release = releaseVersion();
  const version = manifestVersion(release);
  const base = JSON.parse(readFileSync(join(src, "manifest.json"), "utf8"));
  const allowed = allowedIds();

  // When a Chrome Web Store listing exists and BrowserRegistration.cs allows only its id, the store package is to
  // be built without the manifest key and checked against the store id here instead.
  const chromeId = chromeIdFromKey(base.key);
  if (!allowed.chrome.includes(chromeId)) {
    fail(`the manifest key gives the Chrome id ${chromeId}, which BrowserRegistration.cs does not allow (${allowed.chrome.join(", ")})`);
  }

  if (!allowed.firefox.includes(FIREFOX_ID)) {
    fail(`the Firefox id ${FIREFOX_ID} is not in BrowserRegistration.cs (${allowed.firefox.join(", ")})`);
  }

  const chrome = { ...base, version, version_name: release };
  const firefox = { ...base, version };
  delete firefox.key;
  delete firefox.minimum_chrome_version;
  firefox.background = { scripts: ["shared.js", "background.js"] };
  firefox.browser_specific_settings = {
    gecko: {
      id: FIREFOX_ID,
      strict_min_version: "128.0",
      data_collection_permissions: { required: ["none"] },
    },
  };

  rmSync(dist, { recursive: true, force: true });
  for (const [name, manifest] of [["chrome", chrome], ["firefox", firefox]]) {
    const out = join(dist, name);
    mkdirSync(out, { recursive: true });
    for (const file of SHIPPED) {
      if (!existsSync(join(src, file))) {
        fail(`src/${file} is missing`);
      }

      mkdirSync(dirname(join(out, file)), { recursive: true });
      copyFileSync(join(src, file), join(out, file));
    }

    writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
  }

  return { release, version, chromeId };
}

if (process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))) {
  const result = build();
  const zipAt = process.argv.indexOf("--zip");
  if (zipAt > 0) {
    const dir = process.argv[zipAt + 1];
    const nameAt = process.argv.indexOf("--name");
    const prefix = nameAt > 0 ? process.argv[nameAt + 1] : `Xrypt-browser-link-${result.release}`;
    if (!dir || !prefix || /[\\/]/.test(prefix)) {
      fail("usage: --zip <dir> [--name <file prefix>]");
    }

    mkdirSync(dir, { recursive: true });
    for (const name of ["chrome", "firefox"]) {
      const out = join(dir, `${prefix}-${name}.zip`);
      zip(join(dist, name), out);
      console.log("wrote " + out);
    }
  }

  console.log(`Xrypt Browser link ${result.release} (manifest ${result.version}); Chrome id ${result.chromeId}, Firefox id ${FIREFOX_ID}`);
}
