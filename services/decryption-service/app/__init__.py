"""Finance Decryption Service -- the sole holder of the CKKS secret key.

The corrected report calls this component the Finance Decryption Service; the
task brief calls it the Bank Portal. They are the same process with the same
custody rules (build contract, invariant 2):

  * the CKKS secret key is generated here, sealed here with AES-256-GCM under
    ``BANK_KEK`` and unsealed here, inside a SEAL worker this process spawns and
    kills for one authorised decryption;
  * no route, client, log line or serialiser in this package emits it;
  * the service keeps its own PostgreSQL database (``awana_bank``) so that a
    compromise of the application database yields ciphertext and nothing else.
"""
