import { createHash } from "node:crypto";
import { join } from "node:path";
import { walletCacheEnvVar } from "@sig-net/midnight-contract-deploy";

/**
 * The env that keeps a wallet's sync cache in this run's artifact directory, one file
 * per seed, instead of the package's default in the repository root, so no run resumes
 * from another run's chain.
 *
 * @param artifactDir - This run's artifact directory.
 * @param label - The wallet's role name, which names its cache path variable.
 * @param seed - The wallet seed, which names its cache file.
 * @returns The env naming the wallet's cache path.
 */
export function walletCacheEnv(
  artifactDir: string,
  label: string,
  seed: string,
): Record<string, string> {
  const fingerprint = createHash("sha256").update(seed).digest("hex").slice(0, 12);
  return { [walletCacheEnvVar(label)]: join(artifactDir, `wallet-cache-${fingerprint}.json`) };
}
