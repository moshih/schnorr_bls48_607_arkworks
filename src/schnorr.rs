use ark_bls48_607::Fr as BlsFr;
use ark_crypto_primitives::{
    crh::{poseidon, CRHScheme, CRHSchemeGadget},
    sponge::poseidon::{find_poseidon_ark_and_mds, PoseidonConfig, PoseidonDefaultConfigEntry},
};
use ark_ec::{twisted_edwards::Affine, AffineRepr, CurveGroup, PrimeGroup};
use ark_ed_on_bls48_607::{constraints::EdwardsVar, EdwardsConfig, EdwardsProjective};
use ark_ff::{BigInteger, PrimeField, ToConstraintField, UniformRand};
use ark_r1cs_std::{
    alloc::{AllocVar, AllocationMode},
    boolean::Boolean,
    convert::{ToBitsGadget, ToConstraintFieldGadget},
    eq::EqGadget,
    fields::fp::FpVar,
    groups::CurveVar,
    select::CondSelectGadget,
    GR1CSVar,
};
use ark_relations::{
    gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, Namespace, SynthesisError},
    ns,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::Rng;
use std::{borrow::Borrow, sync::OnceLock};

type F = BlsFr;
type BlsFrV = FpVar<BlsFr>;
type EdwardsProjectiveFr = <EdwardsProjective as PrimeGroup>::ScalarField;

const SCHNORR_HASH_SEPARATOR: u8 = 0x03;

/// Generates Poseidon parameters for BLS48-607's 541-bit scalar field `Fr`.
///
/// Since `2 | (r - 1)`, `3 | (r - 1)`, and `5 | (r - 1)` for BLS48-607's `Fr`
/// while `gcd(7, r - 1) = 1`, we use `alpha = 7` (the smallest valid S-box
/// exponent) with 8 full rounds and 96 partial rounds for 256-bit security.
pub fn gen_poseidon_params(rate: usize, optimized_for_weights: bool) -> PoseidonConfig<F> {
    let params_set = if !optimized_for_weights {
        [
            PoseidonDefaultConfigEntry::new(2, 7, 8, 96, 0),
            PoseidonDefaultConfigEntry::new(3, 7, 8, 96, 0),
            PoseidonDefaultConfigEntry::new(4, 7, 8, 96, 0),
            PoseidonDefaultConfigEntry::new(5, 7, 8, 97, 0),
            PoseidonDefaultConfigEntry::new(6, 7, 8, 97, 0),
            PoseidonDefaultConfigEntry::new(7, 7, 8, 97, 0),
            PoseidonDefaultConfigEntry::new(8, 7, 8, 97, 0),
        ]
    } else {
        [
            PoseidonDefaultConfigEntry::new(2, 19, 8, 64, 0),
            PoseidonDefaultConfigEntry::new(3, 19, 8, 64, 0),
            PoseidonDefaultConfigEntry::new(4, 19, 8, 64, 0),
            PoseidonDefaultConfigEntry::new(5, 19, 8, 65, 0),
            PoseidonDefaultConfigEntry::new(6, 19, 8, 65, 0),
            PoseidonDefaultConfigEntry::new(7, 19, 8, 65, 0),
            PoseidonDefaultConfigEntry::new(8, 19, 8, 65, 0),
        ]
    };

    for param in params_set.iter() {
        if param.rate == rate {
            let (ark, mds) = find_poseidon_ark_and_mds::<F>(
                F::MODULUS_BIT_SIZE as u64,
                rate,
                param.full_rounds as u64,
                param.partial_rounds as u64,
                param.skip_matrices as u64,
            );

            return PoseidonConfig {
                full_rounds: param.full_rounds,
                partial_rounds: param.partial_rounds,
                alpha: param.alpha as u64,
                ark,
                mds,
                rate: param.rate,
                capacity: 1,
            };
        }
    }

    panic!("could not generate poseidon params for rate {}", rate);
}

fn default_poseidon_params() -> &'static PoseidonConfig<F> {
    static PARAMS: OnceLock<PoseidonConfig<F>> = OnceLock::new();
    PARAMS.get_or_init(|| gen_poseidon_params(2, false))
}

pub fn poseidon_hash(input: &[F]) -> F {
    poseidon::CRH::evaluate(default_poseidon_params(), input).unwrap()
}

pub(crate) fn poseidon_hash_zk(input: &[FpVar<F>]) -> Result<FpVar<F>, SynthesisError> {
    let params_var = poseidon::constraints::CRHParametersVar {
        parameters: default_poseidon_params().clone(),
    };
    poseidon::constraints::CRHGadget::evaluate(&params_var, input)
}

/// Converts an element of the embedded curve's scalar field (538-bit) into an
/// element of its base field `BlsFr` (541-bit).
pub(crate) fn fr_to_fq<C, Fq>(x: <C as PrimeGroup>::ScalarField) -> Fq
where
    C: CurveGroup<BaseField = Fq>,
    Fq: PrimeField,
{
    let bits = x.into_bigint().to_bits_le();
    Fq::from_bigint(Fq::BigInt::from_bits_le(&bits)).unwrap()
}

#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct SchnorrPrivkey(EdwardsProjectiveFr);

#[derive(Debug, Eq, PartialEq, Clone, Copy, Default, CanonicalSerialize, CanonicalDeserialize)]
pub struct SchnorrPubkey(pub EdwardsProjective);

#[derive(Clone)]
pub struct SchnorrPubkeyVar(pub EdwardsVar);

#[derive(Debug, Eq, PartialEq, Clone, Copy, Default, CanonicalSerialize, CanonicalDeserialize)]
pub struct SchnorrSignature {
    /// Challenge
    pub e: EdwardsProjectiveFr,
    /// Response to challenge
    pub s: EdwardsProjectiveFr,
}

#[derive(Clone)]
pub struct SchnorrSignatureVar {
    /// Challenge lifted to `BlsFr`
    pub e: BlsFrV,
    /// Response lifted to `BlsFr`
    pub s: BlsFrV,
}

impl AllocVar<SchnorrSignature, BlsFr> for SchnorrSignatureVar {
    fn new_variable<T: Borrow<SchnorrSignature>>(
        cs: impl Into<Namespace<BlsFr>>,
        f: impl FnOnce() -> Result<T, SynthesisError>,
        mode: AllocationMode,
    ) -> Result<Self, SynthesisError> {
        let ns = cs.into();
        let cs = ns.cs();

        // Signatures live in the embedded curve's scalar field (538-bit).
        // Lift them injectively into `BlsFr` (541-bit) for circuit arithmetic.
        let sig = f().map(|s| *s.borrow());
        let lifted_s = sig.map(|s| fr_to_fq::<EdwardsProjective, BlsFr>(s.s));
        let lifted_e = sig.map(|s| fr_to_fq::<EdwardsProjective, BlsFr>(s.e));

        let s_var = BlsFrV::new_variable(ns!(cs, "sig s var"), || lifted_s, mode)?;
        let e_var = BlsFrV::new_variable(ns!(cs, "sig e var"), || lifted_e, mode)?;

        Ok(SchnorrSignatureVar { e: e_var, s: s_var })
    }
}

impl<'a> From<&'a SchnorrPrivkey> for SchnorrPubkey {
    fn from(privkey: &'a SchnorrPrivkey) -> SchnorrPubkey {
        let g = EdwardsProjective::generator();
        let pubkey = g * privkey.0;
        SchnorrPubkey(pubkey)
    }
}

impl SchnorrPubkey {
    pub fn verify(&self, msg: &BlsFr, sig: &SchnorrSignature) -> bool {
        // com = g^s * pubkey^e
        let g = EdwardsProjective::generator();
        let com = g * sig.s + self.0 * sig.e;

        // digest = H(domain_sep || com.x || com.y || msg)
        let mut hash_input = vec![BlsFr::from(SCHNORR_HASH_SEPARATOR)];
        hash_input.extend(com.into_affine().xy().map(|t| vec![t.0, t.1]).unwrap());
        hash_input.push(*msg);
        let digest = poseidon_hash(&hash_input);

        // Truncate digest to `r_bitlen - 1` bits so it always fits in the embedded scalar field.
        let e = {
            let digest_bits = digest.into_bigint().to_bits_le();
            let r_bitlen = EdwardsProjectiveFr::MODULUS_BIT_SIZE as usize;
            let truncated_bits = &digest_bits[..r_bitlen - 1];

            EdwardsProjectiveFr::from_bigint(
                <EdwardsProjectiveFr as PrimeField>::BigInt::from_bits_le(truncated_bits),
            )
            .unwrap()
        };

        e == sig.e
    }

    pub fn to_field_elems(&self) -> Result<Vec<BlsFr>, SynthesisError> {
        let mut buf: Vec<F> = Vec::new();
        buf.extend_from_slice(&self.0.into_affine().to_field_elements().unwrap());
        Ok(buf)
    }
}

impl SchnorrPrivkey {
    pub fn gen(mut rng: impl Rng) -> SchnorrPrivkey {
        SchnorrPrivkey(EdwardsProjectiveFr::rand(&mut rng))
    }

    /// Signs `msg` under `self`, returning `(e, s)` where `e` is the challenge
    /// and `s = k - e * privkey` is the response.
    pub fn sign(&self, mut rng: impl Rng, msg: &BlsFr) -> SchnorrSignature {
        let g = EdwardsProjective::generator();
        let k = EdwardsProjectiveFr::rand(&mut rng);
        let com = g * k;

        let mut hash_input = vec![BlsFr::from(SCHNORR_HASH_SEPARATOR)];
        hash_input.extend(com.into_affine().xy().map(|t| vec![t.0, t.1]).unwrap());
        hash_input.push(*msg);
        let digest = poseidon_hash(&hash_input);

        let e = {
            let digest_bits = digest.into_bigint().to_bits_le();
            let r_bitlen = EdwardsProjectiveFr::MODULUS_BIT_SIZE as usize;
            let truncated_bits = &digest_bits[..r_bitlen - 1];

            EdwardsProjectiveFr::from_bigint(
                <EdwardsProjectiveFr as PrimeField>::BigInt::from_bits_le(truncated_bits),
            )
            .expect("couldn't convert BaseField elem to ScalarField elem")
        };

        let s = k - (e * self.0);

        SchnorrSignature { e, s }
    }

    pub fn sign_with_time(&self, rng: impl Rng, msg: &BlsFr, time: &BlsFr) -> SchnorrSignature {
        let full_msg = [*msg, *time];
        let digest = poseidon_hash(full_msg.as_slice());
        self.sign(rng, &digest)
    }
}

impl SchnorrPubkeyVar {
    pub fn to_constraint_field(&self) -> Result<Vec<FpVar<F>>, SynthesisError> {
        self.0.to_constraint_field()
    }

    /// Verifies the given `(msg, sig)` pair under `self` in zero-knowledge.
    pub fn verify(
        &self,
        msg: &BlsFrV,
        sig: &SchnorrSignatureVar,
    ) -> Result<Boolean<BlsFr>, SynthesisError> {
        let cs = self.0.cs().or(msg.cs()).or(sig.e.cs()).or(sig.s.cs());

        // Constant group generator
        let g = EdwardsProjective::generator();
        let gv = EdwardsVar::new_constant(ns!(cs, "ed_on_bls48_607 gen"), g)?;

        // r = g^s + pubkey^e
        let SchnorrSignatureVar { e, s } = sig;
        let s_bits = s.to_bits_le()?;
        let e_bits = e.to_bits_le()?;
        let r = {
            let g_s = gv.scalar_mul_le(s_bits.iter())?;
            let pubkey_e = self.0.scalar_mul_le(e_bits.iter())?;
            g_s + pubkey_e
        };

        // e' = H(domain_sep || r.x || r.y || msg)
        let hash_input = vec![
            FpVar::Constant(BlsFr::from(SCHNORR_HASH_SEPARATOR)),
            r.x,
            r.y,
            msg.clone(),
        ];
        let e_prime = poseidon_hash_zk(&hash_input)?;

        // Check that `e'` and `e` agree on the truncated `scalar_mod_bitlen - 1` bits,
        // and that the remaining high bits of `e` are zero.
        let e_prime_bits = e_prime.to_bits_le()?;
        let scalar_mod_bitlen = EdwardsProjectiveFr::MODULUS_BIT_SIZE as usize;
        let low_bits_eq =
            e_prime_bits[..scalar_mod_bitlen - 1].is_eq(&e_bits[..scalar_mod_bitlen - 1])?;
        let mut high_bits_zero = Boolean::TRUE;
        for bit in &e_bits[scalar_mod_bitlen - 1..] {
            high_bits_zero = high_bits_zero & !bit;
        }

        Ok(low_bits_eq & high_bits_zero)
    }
}

impl GR1CSVar<F> for SchnorrPubkeyVar {
    type Value = SchnorrPubkey;

    fn cs(&self) -> ConstraintSystemRef<F> {
        self.0.cs()
    }

    fn value(&self) -> Result<Self::Value, SynthesisError> {
        Ok(SchnorrPubkey(self.0.value()?))
    }
}

impl AllocVar<SchnorrPubkey, F> for SchnorrPubkeyVar {
    fn new_variable<T: Borrow<SchnorrPubkey>>(
        cs: impl Into<Namespace<F>>,
        f: impl FnOnce() -> Result<T, SynthesisError>,
        mode: AllocationMode,
    ) -> Result<Self, SynthesisError> {
        let ns = cs.into();
        let cs = ns.cs();

        // Keep `f()` inside the closure passed to `EdwardsVar::new_variable` so that
        // setup mode (when `f()` returns `AssignmentMissing`) still allocates the circuit.
        let ed_var = <EdwardsVar as AllocVar<Affine<EdwardsConfig>, _>>::new_variable(
            ns!(cs, "entry"),
            || f().map(|pk| pk.borrow().0.into_affine()),
            mode,
        )?;

        Ok(Self(ed_var))
    }
}

impl CondSelectGadget<BlsFr> for SchnorrPubkeyVar {
    fn conditionally_select(
        cond: &Boolean<BlsFr>,
        true_value: &Self,
        false_value: &Self,
    ) -> Result<Self, SynthesisError> {
        let selected = EdwardsVar::conditionally_select(cond, &true_value.0, &false_value.0)?;
        Ok(SchnorrPubkeyVar(selected))
    }
}

/// R1CS circuit proving knowledge of a valid Schnorr signature `sig` on public
/// message `msg` under public key `pubkey` over `ed_on_bls48_607` / `bls48_607`.
#[derive(Clone, Default)]
pub struct SchnorrCircuit {
    pub msg: Option<BlsFr>,
    pub pubkey: Option<SchnorrPubkey>,
    pub sig: Option<SchnorrSignature>,
}

impl SchnorrCircuit {
    pub fn new(msg: BlsFr, pubkey: SchnorrPubkey, sig: SchnorrSignature) -> Self {
        Self {
            msg: Some(msg),
            pubkey: Some(pubkey),
            sig: Some(sig),
        }
    }

    /// Formats the public inputs `[msg, pubkey.x, pubkey.y]` in the exact order
    /// allocated by [`SchnorrCircuit::generate_constraints`].
    pub fn public_inputs(msg: &BlsFr, pubkey: &SchnorrPubkey) -> Result<Vec<BlsFr>, SynthesisError> {
        let mut inputs = vec![*msg];
        inputs.extend(pubkey.to_field_elems()?);
        Ok(inputs)
    }
}

impl ConstraintSynthesizer<BlsFr> for SchnorrCircuit {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<BlsFr>,
    ) -> Result<(), SynthesisError> {
        let msg_var = BlsFrV::new_input(ns!(cs, "msg"), || {
            self.msg.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let pubkey_var = SchnorrPubkeyVar::new_input(ns!(cs, "pubkey"), || {
            self.pubkey.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let sig_var = SchnorrSignatureVar::new_witness(ns!(cs, "sig"), || {
            self.sig.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let is_valid = pubkey_var.verify(&msg_var, &sig_var)?;
        is_valid.enforce_equal(&Boolean::TRUE)?;

        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use ark_bls48_607::Bls48_607;
    use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
    use ark_groth16::{prepare_verifying_key, Groth16};
    use ark_relations::gr1cs::ConstraintSystem;
    use ark_std::{
        rand::{rngs::StdRng, RngCore, SeedableRng},
        test_rng,
    };
    use std::time::Instant;

    #[test]
    fn schnorr_sign() {
        let mut rng = test_rng();

        for _ in 0..100 {
            let privkey = SchnorrPrivkey::gen(&mut rng);
            let msg = BlsFr::rand(&mut rng);
            let sig = privkey.sign(&mut rng, &msg);
            let pubkey: SchnorrPubkey = (&privkey).into();
            assert!(pubkey.verify(&msg, &sig));
        }
    }

    #[test]
    fn schnorr_verify_r1cs() -> Result<(), SynthesisError> {
        let mut rng = test_rng();

        for _ in 0..5 {
            let cs = ConstraintSystem::<BlsFr>::new_ref();

            let privkey = SchnorrPrivkey::gen(&mut rng);
            let pubkey: SchnorrPubkey = (&privkey).into();
            let msg = BlsFr::rand(&mut rng);
            let sig = privkey.sign(&mut rng, &msg);

            let msg_var = BlsFrV::new_input(cs.clone(), || Ok(msg))?;
            let pubkey_var = SchnorrPubkeyVar::new_input(cs.clone(), || Ok(&pubkey))?;
            let sig_var = SchnorrSignatureVar::new_witness(cs.clone(), || Ok(&sig))?;

            let success = pubkey_var.verify(&msg_var, &sig_var)?;
            success.enforce_equal(&Boolean::TRUE)?;
            assert!(cs.is_satisfied()?);
            assert!(pubkey.verify(&msg, &sig));

            // Tampered message must fail both native and circuit verification.
            let bad_msg = BlsFr::rand(&mut rng);
            assert!(!pubkey.verify(&bad_msg, &sig));

            let bad_cs = ConstraintSystem::<BlsFr>::new_ref();
            let bad_circuit = SchnorrCircuit::new(bad_msg, pubkey, sig);
            bad_circuit.generate_constraints(bad_cs.clone())?;
            assert!(!bad_cs.is_satisfied()?);
        }

        Ok(())
    }

    #[test]
    fn groth16_schnorr_setup_prove_verify() -> Result<(), Box<dyn std::error::Error>> {
        let mut rng = StdRng::seed_from_u64(test_rng().next_u64());

        // 1. Inspect the circuit constraint count.
        let privkey = SchnorrPrivkey::gen(&mut rng);
        let pubkey: SchnorrPubkey = (&privkey).into();
        let msg = BlsFr::rand(&mut rng);
        let sig = privkey.sign(&mut rng, &msg);
        assert!(pubkey.verify(&msg, &sig));

        let cs = ConstraintSystem::<BlsFr>::new_ref();
        SchnorrCircuit::new(msg, pubkey, sig).generate_constraints(cs.clone())?;
        assert!(cs.is_satisfied()?);
        println!(
            "SchnorrCircuit constraints: {}, instance vars: {}, witness vars: {}",
            cs.num_constraints(),
            cs.num_instance_variables(),
            cs.num_witness_variables()
        );

        // 2. Trusted setup: generate proving key and verifying key over BLS48-607.
        let t0 = Instant::now();
        let (pk, vk) = Groth16::<Bls48_607>::setup(SchnorrCircuit::default(), &mut rng)?;
        let pvk = prepare_verifying_key::<Bls48_607>(&vk);
        println!("Groth16 setup (pk, vk): {:?}", t0.elapsed());

        // 3. Create Groth16 proof.
        let t1 = Instant::now();
        let circuit = SchnorrCircuit::new(msg, pubkey, sig);
        let proof = Groth16::<Bls48_607>::prove(&pk, circuit, &mut rng)?;
        println!("Groth16 prove: {:?}", t1.elapsed());

        // 4. Verify proof against valid public inputs using both `vk` and `pvk`.
        let public_inputs = SchnorrCircuit::public_inputs(&msg, &pubkey)?;
        let t2 = Instant::now();
        assert!(Groth16::<Bls48_607>::verify(&vk, &public_inputs, &proof)?);
        println!("Groth16 verify (vk): {:?}", t2.elapsed());

        let t3 = Instant::now();
        assert!(Groth16::<Bls48_607>::verify_with_processed_vk(
            &pvk,
            &public_inputs,
            &proof
        )?);
        println!("Groth16 verify (pvk): {:?}", t3.elapsed());

        // 5. Reject proof with wrong public message or wrong public key.
        let wrong_msg = BlsFr::rand(&mut rng);
        let wrong_msg_inputs = SchnorrCircuit::public_inputs(&wrong_msg, &pubkey)?;
        assert!(!Groth16::<Bls48_607>::verify_with_processed_vk(
            &pvk,
            &wrong_msg_inputs,
            &proof
        )?);

        let wrong_pubkey: SchnorrPubkey = (&SchnorrPrivkey::gen(&mut rng)).into();
        let wrong_pk_inputs = SchnorrCircuit::public_inputs(&msg, &wrong_pubkey)?;
        assert!(!Groth16::<Bls48_607>::verify_with_processed_vk(
            &pvk,
            &wrong_pk_inputs,
            &proof
        )?);

        Ok(())
    }
}
