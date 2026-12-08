# bls48_607_schnorr

Schnorr signatures, Poseidon hashing, and a Groth16 zero-knowledge signature verification circuit over the **BLS48-607** pairing-friendly curve and its embedded complete twisted Edwards curve **`ed_on_bls48_607`**.

## Overview

- **Outer pairing curve**: `ark-bls48-607` (`Bls48_607`, 607-bit base field `Fq`, 541-bit scalar field `Fr`, embedding degree 48).
- **Embedded curve**: `ark-ed-on-bls48-607` (complete twisted Edwards curve `-x^2 + y^2 = 1 + d*x^2*y^2` over `Bls48_607::Fr` with `d = -11000/11001`, cofactor `8`, 538-bit prime-order subgroup).
- **Hash function**: Poseidon CRH over `Bls48_607::Fr` with `alpha = 7` (`gcd(7, r - 1) = 1`), `rate = 2`, `capacity = 1`, `full_rounds = 8`, `partial_rounds = 96`.
- **Circuit & Proof system**: `SchnorrCircuit` implementing `ConstraintSynthesizer<BlsFr>` with Groth16 setup, proving, and verification over `Bls48_607`.

## Running Tests

```bash
cargo test -- --nocapture
```
# schnorr_bls48_607_arkworks
