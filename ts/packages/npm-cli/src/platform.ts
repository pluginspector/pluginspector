/** Where the standalone binaries live and what each one is called. */

import { homedir } from "node:os";
import { join } from "node:path";

/** GitHub repository whose releases carry the binaries. */
export const RELEASE_REPO = "pluginspector/pluginspector";

const OS: Partial<Record<NodeJS.Platform, string>> = {
  darwin: "macos",
  linux: "linux",
  win32: "windows",
};

/**
 * The platform-arch pairs a release ships a binary for. macOS has none (GitHub's macOS
 * runners queue for hours), so a Mac runs the PyPI package through uvx.
 */
const SUPPORTED = new Set(["linux-x64", "linux-arm64", "windows-x64"]);

/** No release target exists for this platform-arch pair. */
export class UnsupportedPlatform extends Error {
  constructor(platform: string, arch: string) {
    super(`no prebuilt binary for ${platform}-${arch}`);
    this.name = "UnsupportedPlatform";
  }
}

/** Release asset name for this platform, e.g. `pluginspector-0.1.0-linux-x64`. */
export function assetName(platform: NodeJS.Platform, arch: string, version: string): string {
  const os = OS[platform];
  const target = `${os}-${arch}`;
  if (os === undefined || !SUPPORTED.has(target)) {
    throw new UnsupportedPlatform(platform, arch);
  }
  return `pluginspector-${version}-${target}${os === "windows" ? ".exe" : ""}`;
}

/** Download URL of a release asset. */
export function assetUrl(version: string, asset: string): string {
  return `https://github.com/${RELEASE_REPO}/releases/download/v${version}/${asset}`;
}

/** Default cache root: `$XDG_CACHE_HOME/pluginspector`, else `~/.cache/pluginspector`. */
export function defaultCacheRoot(): string {
  const xdg = process.env.XDG_CACHE_HOME;
  return join(xdg && xdg.length > 0 ? xdg : join(homedir(), ".cache"), "pluginspector");
}
