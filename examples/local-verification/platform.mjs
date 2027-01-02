// SQF uses GOARCH spelling for its platform pairs.
export function platformPair(os = process.platform, arch = process.arch) {
  if (os === "linux" && arch === "x64") return "linux/amd64";
  if (os === "darwin" && arch === "x64") return "darwin/amd64";
  if (os === "darwin" && arch === "arm64") return "darwin/arm64";
  throw new Error("Unsupported example platform: " + os + "-" + arch);
}
