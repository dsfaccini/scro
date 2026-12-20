/**
 * WebCrypto Modern Algorithms (`ML-KEM-768` and `X25519`) supported by Node 26
 * and Bun 1.4, not yet in `@types/node`'s `webcrypto.SubtleCrypto`.
 */
import type { webcrypto } from "node:crypto"

declare module "crypto" {
  namespace webcrypto {
    interface EncapsulatedBits {
      readonly ciphertext: ArrayBuffer
      readonly sharedKey: ArrayBuffer
    }

    interface SubtleCrypto {
      generateKey(
        algorithm: "ML-KEM-768" | { readonly name: "ML-KEM-768" },
        extractable: boolean,
        keyUsages: ReadonlyArray<"encapsulateBits" | "decapsulateBits">,
      ): Promise<webcrypto.CryptoKeyPair>
      generateKey(
        algorithm: "X25519" | { readonly name: "X25519" },
        extractable: boolean,
        keyUsages: ReadonlyArray<webcrypto.KeyUsage>,
      ): Promise<webcrypto.CryptoKeyPair>
      importKey(
        format: "raw-public",
        keyData: BufferSource,
        algorithm: "ML-KEM-768" | { readonly name: "ML-KEM-768" },
        extractable: boolean,
        keyUsages: ReadonlyArray<"encapsulateBits">,
      ): Promise<webcrypto.CryptoKey>
      exportKey(format: "raw-public", key: webcrypto.CryptoKey): Promise<ArrayBuffer>
      encapsulateBits(
        encapsulationAlgorithm: "ML-KEM-768" | { readonly name: "ML-KEM-768" },
        encapsulationKey: webcrypto.CryptoKey,
      ): Promise<EncapsulatedBits>
      decapsulateBits(
        decapsulationAlgorithm: "ML-KEM-768" | { readonly name: "ML-KEM-768" },
        decapsulationKey: webcrypto.CryptoKey,
        ciphertext: BufferSource,
      ): Promise<ArrayBuffer>
    }
  }
}
