import { createHash } from "node:crypto";

/** Incremental SHA3-512 backed by node:crypto. */
export function createSha3_512() {
  const hash = createHash("sha3-512");
  const hasher = {
    update(data) {
      hash.update(data);
      return hasher;
    },
    digest(encoding) {
      return encoding === "hex" ? hash.digest("hex") : new Uint8Array(hash.digest());
    },
  };
  return hasher;
}
