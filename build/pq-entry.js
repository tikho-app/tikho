// keygenFrom: für das Support-Pult (Schlüssel aus einem Geheimnis ableiten).
// Bündelt nur ML-KEM-1024 (FIPS 203, Sicherheitsstufe 5) aus @noble/post-quantum für den Browser.
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
export const kem = {
  keygen: () => ml_kem1024.keygen(),
  keygenFrom: (seed) => ml_kem1024.keygen(seed),
  encapsulate: (ek) => ml_kem1024.encapsulate(ek),
  decapsulate: (ct, dk) => ml_kem1024.decapsulate(ct, dk),
};
