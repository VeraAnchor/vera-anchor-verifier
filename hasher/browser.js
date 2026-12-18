import { sha3_512 } from "@noble/hashes/sha3.js";

/** Incremental SHA3-512 backed by @noble/hashes. No node:* import. */
export function createSha3_512() {
  const hash = sha3_512.create();
  const hasher = {
    update(data) {
      hash.update(data);
      return hasher;
    },
    digest(encoding) {
      const bytes = hash.digest();
      if (encoding !== "hex") return bytes;
      let out = "";
      for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
      return out;
    },
  };
  return hasher;
}
