use crate::{B32, KeyGen, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature};

fn vector<P: MlDsaParams>(public: &[u8], encoded: &[u8]) {
    let seed = B32::try_from(core::array::from_fn::<_, 32, _>(|i| i as u8).as_slice()).unwrap();
    let pair = P::key_gen_internal(&seed);
    assert_eq!(pair.verifying_key().encode().as_slice(), public);
    let signature = pair.signing_key().sign_deterministic(b"Nito RUSTSEC-2025-0144 regression", b"r112").unwrap();
    assert_eq!(signature.encode().as_slice(), encoded);
    let decoded = Signature::<P>::try_from(encoded).unwrap();
    assert!(pair.verifying_key().verify_with_context(b"Nito RUSTSEC-2025-0144 regression", b"r112", &decoded));
    assert!(!pair.verifying_key().verify_with_context(b"Nito RUSTSEC-2025-0144 altered", b"r112", &decoded));
    assert!(!pair.verifying_key().verify_with_context(b"Nito RUSTSEC-2025-0144 regression", b"altered", &decoded));
}

#[test]
fn deterministic_ml_dsa_44_vector() {
    vector::<MlDsa44>(include_bytes!("r112-vectors/ML-DSA-44.pub"), include_bytes!("r112-vectors/ML-DSA-44.sig"));
}

#[test]
fn deterministic_ml_dsa_65_vector() {
    vector::<MlDsa65>(include_bytes!("r112-vectors/ML-DSA-65.pub"), include_bytes!("r112-vectors/ML-DSA-65.sig"));
}

#[test]
fn deterministic_ml_dsa_87_vector() {
    vector::<MlDsa87>(include_bytes!("r112-vectors/ML-DSA-87.pub"), include_bytes!("r112-vectors/ML-DSA-87.sig"));
}
