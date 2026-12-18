export type Sha3_512Hasher = {
  update(data: Uint8Array): Sha3_512Hasher;
  digest(): Uint8Array;
  digest(encoding: "hex"): string;
};
export function createSha3_512(): Sha3_512Hasher;
