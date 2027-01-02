import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  canonicalizeSdkJsonBytes,
  computeSdkDigest,
  createMarkerDeclarationPackage,
} from "sqf/ext-sdk";

const outRoot = process.argv[2];
const sourceId = process.argv[3] ?? "ext-rust";
const relLoc = "packages/org.example__rust/0.1.1";
const pkg = createMarkerDeclarationPackage({
  path: "org.example/rust",
  packageRevision: "0.1.1",
  author: "example-author",
  platforms: ["linux/amd64", "darwin/amd64", "darwin/arm64"],
  capabilities: [
    {
      localId: "cargo-toml",
      revision: "0.1.0",
      marker: {
        type: "org.example/cargo-toml",
        revision: "0.1.0",
        filename: "Cargo.toml",
        label: "Rust",
      },
    },
    {
      localId: "rust-toolchain",
      revision: "0.1.0",
      marker: {
        type: "org.example/rust-toolchain",
        revision: "0.1.0",
        filename: "rust-toolchain.toml",
        label: "RustToolchain",
      },
    },
  ],
  materials: [
    {
      id: "spec",
      role: "marker-spec",
      mediaType: "text/plain",
      path: "materials/rust-marker-spec.txt",
      bytes: new TextEncoder().encode(
        "Declarative Cargo.toml and rust-toolchain.toml marker specification.\n",
      ),
    },
  ],
});

const pkgDir = join(outRoot, ...relLoc.split("/"));
mkdirSync(pkgDir, { recursive: true });
writeFileSync(join(pkgDir, "manifest.canonical.json"), pkg.canonicalBytes);
writeFileSync(join(pkgDir, "manifest.sha256"), `${pkg.manifestDigest}\n`);
writeFileSync(
  join(pkgDir, "envelope.canonical.json"),
  canonicalizeSdkJsonBytes(pkg.envelope),
);
for (const [mPath, mBytes] of Object.entries(pkg.materials)) {
  const abs = join(pkgDir, ...mPath.split("/"));
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, mBytes);
}
const indexObj = {
  packages: [
    {
      autoSelect: true,
      location: relLoc,
      manifestDigest: pkg.manifestDigest,
      markers: pkg.manifest.capabilities.map((cap) => ({
        capabilityRef: `${pkg.manifest.path}/${cap.localId}@${cap.revision}`,
        filename: cap.marker.filename,
        label: cap.marker.label,
        operator: cap.marker.operator,
        revision: cap.marker.revision,
        type: cap.marker.type,
      })),
      packageRevision: pkg.manifest.packageRevision,
      path: pkg.manifest.path,
      replaces: [],
    },
  ],
  schema: "ext-source-index/1",
  sourceId,
};
const indexBytes = canonicalizeSdkJsonBytes(indexObj);
writeFileSync(join(outRoot, "index.canonical.json"), indexBytes);
writeFileSync(
  join(outRoot, "index.sha256"),
  `${computeSdkDigest(indexBytes)}\n`,
);
console.log(
  JSON.stringify({
    sourceId,
    manifestDigest: pkg.manifestDigest,
    indexDigest: computeSdkDigest(indexBytes),
  }),
);
