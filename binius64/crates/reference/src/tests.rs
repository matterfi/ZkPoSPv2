//! Tests of the host reference.
//!
//! Known-answer vectors:
//! * BIP32 test vector 1 and SLIP-0010 Ed25519 test vector 1 (published).
//! * QBIP32 vectors of an independent implementation (they do not depend
//!   on the hash choices of this project), with 64-byte seeds.
//! * All 24 secp256k1 and Ed25519 vectors of the QBIP-32 specification
//!   (`spec_vectors`), with the security change of this project for the
//!   non-hardened witness.
//! * QBIP32 BIP44 vectors for 32-byte seeds, computed by an independent
//!   Python implementation written from the paper (pycryptodome KMAC256 and
//!   Keccak-256, Python integers for both curves).
//! * Keccak-dependent vectors (witness keys, h_w, signing hash) computed by
//!   an independent Python implementation of the same specification
//!   (pycryptodome Keccak-256 and KMAC256, Python big integers for the curves).
//!
//! The BIP44 path is m/44'/0'/0'/0/0 (m/44'/0'/0'/0'/0' for SLIP-10). The
//! anchor is m/44'/0'/0' and its parent is m/44'/0'.

use super::*;
use crate::hash::hash768;

const SEED1: &str = "51ab6db10093e800919180fc996cd032cecabe6ad339b176a552942760d4b70bc4bc2be288651c3964396a2efa882b7a48907e936c7871a350b957554b4d6a55";
/// QBIP32 seeds of 32 bytes. QBIP32-secp256k1: the first 32 bytes of SEED1
/// (the seed of the perf tests). QBIP32-Ed25519: 0x01^32.
const SEED_QS: &str = "51ab6db10093e800919180fc996cd032cecabe6ad339b176a552942760d4b70b";
const SEED_QE: [u8; 32] = [1u8; 32];
/// BIP32-Ed25519 seed: 32 bytes 0x09 (bit 253 of SHA512(seed) is zero).
const SEED_ED: [u8; 32] = [9u8; 32];
/// M = SHA256("zkposp test message").
const MSG: &str = "4c713f33ee07c0807f6c597213e23d5d509c424f1c657f4c6026ed12193c059b";

const BIP44: [u32; 5] = [HARDENED | 44, HARDENED, HARDENED, 0, 0];

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    h(s).try_into().unwrap()
}

/// Expected values on the BIP44 path for one scheme.
struct Expected {
    hard_k: &'static str,
    hard_hw: &'static str,
    leaf_k: &'static str,
    leaf_hw: &'static str,
    /// Scalars of m/44'/0'/0', m/44'/0'/0'/0, m/44'/0'/0'/0/0.
    qday_ns: [&'static str; 3],
    /// Public keys of m/44'/0'/0' and m/44'/0'/0'/0.
    qday_pk: [&'static str; 2],
    leaf_w: &'static str,
    sign_h_leaf: &'static str,
    sign_h_hard: &'static str,
}

/// Nodes m, m/44', ..., m/44'/0'/0'/0/0.
fn nodes<S: Scheme>(seed: &[u8]) -> Vec<S::Node> {
    let mut n = vec![S::root(seed).unwrap()];
    for &i in &BIP44 {
        let last = n.last().unwrap();
        let c = if i >= HARDENED { S::hardened_child(last, i) } else { S::normal_child(last, i) };
        n.push(c.unwrap());
    }
    n
}

fn check_scheme<S: Scheme>(seed: &[u8], e: &Expected) {
    let n = nodes::<S>(seed);
    let m = h32(MSG);

    // hard: anchor m/44'/0'/0' from its parent m/44'/0'.
    let hard_in = AnchorInput { parent: n[2].clone(), anchor_index: HARDENED, suffix: vec![] };
    let st = hard::<S>(&hard_in).unwrap();
    assert_eq!(st.k_leaf, h(e.hard_k), "hard K");
    assert_eq!(st.h_w, h32(e.hard_hw), "hard h_w");

    // pruned: anchor + 2 non-hardened steps.
    let pr_in = AnchorInput { parent: n[2].clone(), anchor_index: HARDENED, suffix: vec![0, 0] };
    let st = pruned::<S>(&pr_in).unwrap();
    assert_eq!(st.k_leaf, h(e.leaf_k), "pruned K");
    assert_eq!(st.h_w, h32(e.leaf_hw), "pruned h_w");

    // full: same leaf and h_w as pruned.
    let full_in = FullInput { seed: seed.to_vec(), p: 3, indices: BIP44.to_vec() };
    let fs = full::<S>(&full_in).unwrap();
    assert_eq!((fs.p, fs.t), (3, 2));
    assert_eq!(fs.k_leaf, st.k_leaf, "full K = pruned K");
    assert_eq!(fs.h_w, st.h_w, "full h_w = pruned h_w");

    // qday_pruned: scalars and parent keys public, verifier check passes.
    let pk: Vec<Vec<u8>> = e.qday_pk.iter().map(|s| h(s)).collect();
    let q_in = QdayInput { parent: n[2].clone(), anchor_index: HARDENED, suffix: vec![0, 0], parent_pks: pk.clone() };
    let qs = qday_pruned::<S>(&q_in).unwrap();
    let ns: Vec<[u8; 32]> = e.qday_ns.iter().map(|s| h32(s)).collect();
    assert_eq!(qs.ns, ns, "qday ns");
    assert_eq!(qs.pub_keys, pk);
    assert_eq!(qs.h_w, st.h_w, "qday h_w = pruned h_w");
    assert!(qday_check_keys::<S>(&qs.ns, &qs.pub_keys, &st.k_leaf));

    // qday_hard.
    let qh = qday_hard::<S>(&QdayInput { parent: n[2].clone(), anchor_index: HARDENED, suffix: vec![], parent_pks: vec![] }).unwrap();
    assert_eq!(qh.ns, vec![ns[0]]);
    assert_eq!(qh.h_w, h32(e.hard_hw));
    assert!(qday_check_keys::<S>(&qh.ns, &qh.pub_keys, &h(e.hard_k)));

    // qday_full: same scalars, keys and h_w as qday_pruned.
    let qf = qday_full::<S>(&QdayFullInput { seed: seed.to_vec(), p: 3, indices: BIP44.to_vec(), parent_pks: pk.clone() }).unwrap();
    assert_eq!((qf.p, qf.t), (3, 2));
    assert_eq!(qf.ns, qs.ns);
    assert_eq!(qf.h_w, qs.h_w);

    // sign, and the cross-proof binding.
    assert_eq!(S::witness_key(&n[5]), h32(e.leaf_w), "leaf witness key");
    let si = sign_input(&S::witness_key(&n[5]), &m);
    assert_eq!(si.h, h32(e.sign_h_leaf), "sign h leaf");
    let ss = sign(&si).unwrap();
    assert_eq!(ss, SignStatement { m, h_w: st.h_w });
    assert!(same_binding(&st.h_w, &ss));
    assert_eq!(sign_input(&S::witness_key(&n[3]), &m).h, h32(e.sign_h_hard), "sign h hard");
}

#[test]
fn qbip32_secp256k1_bip44() {
    check_scheme::<Qbip32Secp256k1>(&h(SEED_QS), &Expected {
        hard_k: "03cd33b28a21104acc875ab62e2ed590c8e1268a96e3258e1e3878415d5dd37aba",
        hard_hw: "e0ee3bedd237e0a37c7f6a82738a6fbc3f4de51bd46938ce8f67d0089efc8071",
        leaf_k: "02a445df9284d522bea89ec0f36adf2d06319d36e9713040202f3502160b4a66de",
        leaf_hw: "49a88041fac1136adb1e82e93e87a8863e45fd48ea58898e900f994cae789167",
        qday_ns: [
            "17e641064b2c5e813b544bc8d5de74fc326719fe5bc814f3440f9ea021f908e6",
            "38c97607758b4859c3c0dee5735421d184d1da1d83729c6de38cce3ef31974b9",
            "0f8ade23bc906f7cfb339a324401094ca49b9b058524ae333832dd58c4e2d002",
        ],
        qday_pk: [
            "03cd33b28a21104acc875ab62e2ed590c8e1268a96e3258e1e3878415d5dd37aba",
            "034cf6d1b2ea2b676ba516d1c2be135f991f1cdcf021ec2e7524bb0b64d6a957b9",
        ],
        leaf_w: "3a431f7598c72d64ed00dbcd2f357326c296357326dd1b6e6f4f6c421081bb37",
        sign_h_leaf: "7cfdde2bc6859f0af8c3200295f5b40a48ebf4dbff20a814bcaf5a6e5e559f56",
        sign_h_hard: "ab71ae84481f68ab72af1dac6a1432ebab1532df7dd59361a2ef39ea2cc25da1",
    });
}

#[test]
fn qbip32_ed25519_bip44() {
    check_scheme::<Qbip32Ed25519>(&SEED_QE, &Expected {
        hard_k: "ea4a97229d01f4e387e6722abbcd12b4c4d8a42fc9411f908a73e618123f4f34",
        hard_hw: "bec950c46b2a97146a0da301f4e26b708e92b693a9b0ca1d29cae0777954c4bf",
        leaf_k: "c9013a73a581b0b4645f287e6ec52cc85d21e1172ecd19115a8037757e4f6f7f",
        leaf_hw: "302340ccadafeb07d25fbaaac671ef9638df68c04e789de391dd46f4e825e648",
        qday_ns: [
            "506b96157f493518e624406e3540299e30179ad972582273389b5c6921d1da53",
            "203e148dffa239915cdf9e8ae330fa237a9b932801e9a1b6fd6b4e2527d1da53",
            "68b51e1c5b1ed62874f7bc058acd1ee90da9c813f0850f907c3709eb2dd1da53",
        ],
        qday_pk: [
            "ea4a97229d01f4e387e6722abbcd12b4c4d8a42fc9411f908a73e618123f4f34",
            "8cabcc140eb50302e7dc4b2af24016ad37292d22b7942f517918823bea981b92",
        ],
        leaf_w: "421c397bec1241995f0d475bf97f544b5a92220de07c79929514ecf6a0a86c1a",
        sign_h_leaf: "65fccea1bdfdbc9f80ce8d22a1b190fb1b08627ce500cac48fa7f1ef47a614f4",
        sign_h_hard: "ad597701d0a6a21ece9a718ae1f4fb22b6d893e97cc0b027263c6e1d960a98ae",
    });
}

#[test]
fn bip32_secp256k1_bip44() {
    check_scheme::<Bip32Secp256k1>(&h(SEED1), &Expected {
        hard_k: "036c108a92d59e05d4c61af1150bc4e6fbb3c01a87fe52dd750c0218de49feb4b5",
        hard_hw: "83a53efbe6b153effb1d1dcbf7125d5706b3a95271a8ea6a25fb55d6c8c3771b",
        leaf_k: "03fe244aa976126af2af45fcaada50f69f0850c23dd7038a5a168fc7373aa9b69d",
        leaf_hw: "2e1e11f6fb4edab895469d103b2916ad4d68a3823439431c41bd36b9103cd0f2",
        qday_ns: [
            "942648aabc2fbc831a984a71fc46fdb4a3d826723a0e21f2c1d5fd098e64d715",
            "f843c9d8bdea166f154642084f5c78ae662070d0d33b0456a5ae642c05e85460",
            "c1de6137b218429cffcd98c79c5f8efc8425781bb295b39739ce5a5f3be7ef9f",
        ],
        qday_pk: [
            "036c108a92d59e05d4c61af1150bc4e6fbb3c01a87fe52dd750c0218de49feb4b5",
            "03b11a5ff8775d24aacd0e51b4b66ff43da725e5b98036e8856f163eeea9e6b326",
        ],
        leaf_w: "a48180ae5f57fbfb0106ccc86a6d6044529834d0a6527396b1efa1b22cffb4e6",
        sign_h_leaf: "c7d8e38d7495f2d2bd24d79ebf88798e06ab86a909ef80c39cdf2c566cd65865",
        sign_h_hard: "9b367de37a98c719577c136497020a64dc8bff7b06af3fc6db008312d38df53e",
    });
}

#[test]
fn bip32_ed25519_bip44() {
    check_scheme::<Bip32Ed25519>(&SEED_ED, &Expected {
        hard_k: "5274d71ea995c4dbbcf6abe8dc046e303f39f649414748f2a80d666506332ba5",
        hard_hw: "4e287ea33aa18bf9fa65ac409d903923cff24f5cfef91d93707c61598df5faa4",
        leaf_k: "ea7e3e4ee490bb1d477256cabaf1edd9fc70ef66b1ea801505390063e1f1fd02",
        leaf_hw: "6d6adbdb536ae5aa4efb3db40a1a6b57541fb08d03c33ae6436fb6efa9d1c5a6",
        qday_ns: [
            "88e4441d92be8d60f06e62be6042ac28b5eedb95395b9e6586713c4a82c74c46",
            "f8586d13c6f7e9ec5f7e93b4115d2ec49775bca6fa546c3efe8ea53d84c74c46",
            "c0a2947f8c1b552c54c1b2f33a617dd831d4806d0bc0dcdbbc7f3d5f8bc74c46",
        ],
        qday_pk: [
            "5274d71ea995c4dbbcf6abe8dc046e303f39f649414748f2a80d666506332ba5",
            "07939beb930e40ecae0fc4532f4f2741ecf1ab198af1d438c0dc4449d6fd7d18",
        ],
        leaf_w: "b56a8d2f1060a4fcb46e6b292cc6425045ed5baa48a0ef38e1e39e3d43986274",
        sign_h_leaf: "797c54507424a1c31201a3cca82cb3a73e0572f5d3848a1bc7f689b18ef65178",
        sign_h_hard: "75619d78c6b03135e2df723dbaa6ab20e70dd70f32c0aee59813dd45b9819c2a",
    });
}

#[test]
fn slip10_ed25519_bip44() {
    let seed = h(SEED1);
    let path = [HARDENED | 44, HARDENED, HARDENED, HARDENED, HARDENED];
    let mut n = vec![Slip10Ed25519::root(&seed).unwrap()];
    for &i in &path {
        let c = Slip10Ed25519::hardened_child(n.last().unwrap(), i).unwrap();
        n.push(c);
    }
    let st = hard::<Slip10Ed25519>(&AnchorInput { parent: n[4], anchor_index: HARDENED, suffix: vec![] }).unwrap();
    // Public keys: RFC 8032 key of kL, from Python `cryptography` (Ed25519PrivateKey).
    assert_eq!(st.k_leaf, h("0c8833bd9f32bc15a30acf2862280cfc5c4e4be006b7e79c63e925e5993ce07f"));
    assert_eq!(st.h_w, h32("5f7a7f55a9ae8547f60d5dae68df9d5a8d7e85aab20c2f7f06cf4f98aaf39124"));
    // depth 1: m/44'
    let st1 = hard::<Slip10Ed25519>(&AnchorInput { parent: n[0], anchor_index: HARDENED | 44, suffix: vec![] }).unwrap();
    assert_eq!(st1.k_leaf, h("db86f52d5b385c8509c996a8d550aacd2a8a1f1e9904a7453a24a4a847abbfb1"));
    assert_eq!(st1.h_w, h32("9e67139cb4cb044d522f99fdc0a84b9b4d9d78e282722c506594542aa693c5e0"));
    // qday_hard publishes the signing scalar a = clamp(SHA512(kL)[:32]) of
    // the leaf, not kL (Python hashlib).
    let qh = qday_hard::<Slip10Ed25519>(&QdayInput { parent: n[4], anchor_index: HARDENED, suffix: vec![], parent_pks: vec![] }).unwrap();
    assert_eq!(n[5].kl.to_vec(), h("a34af49d6bf8dd7e9bf3c3ebb4bd28f464fd8b1b4af7ddad850ae485a09d53b1"));
    assert_eq!(qh.ns, vec![h32("c8ec300fd465ddab107a5bc2ff0109eb9c112b1496a08e56597522a6df3d6245")]);
    assert_ne!(qh.ns[0], n[5].kl);
    // The check uses a·B; kL as a published scalar fails.
    assert!(!qday_check_keys::<Slip10Ed25519>(&[n[5].kl], &[], &st.k_leaf));
    assert_eq!(qh.h_w, st.h_w);
    assert!(qday_check_keys::<Slip10Ed25519>(&qh.ns, &qh.pub_keys, &st.k_leaf));
    // full over the 5 hardened steps.
    let fs = full::<Slip10Ed25519>(&FullInput { seed: seed.clone(), p: 5, indices: path.to_vec() }).unwrap();
    assert_eq!((fs.k_leaf.clone(), fs.h_w), (st.k_leaf.clone(), st.h_w));
    // sign with w = c.
    let si = sign_input(&n[5].c, &h32(MSG));
    assert_eq!(si.h, h32("2ba5a975976e406da474b93c0c39f61d81163c425b3808e32a0881af607bb20d"));
    assert!(same_binding(&st.h_w, &sign(&si).unwrap()));
    // no non-hardened derivation, no pruned relation.
    assert!(Slip10Ed25519::normal_child(&n[4], 0).is_none());
    assert_eq!(
        pruned::<Slip10Ed25519>(&AnchorInput { parent: n[4], anchor_index: HARDENED, suffix: vec![0] }),
        Err(RelationError::NoValidKey)
    );
    // seed length 16..=64
    assert!(Slip10Ed25519::root(&[0u8; 15]).is_none());
    assert!(Slip10Ed25519::root(&[0u8; 65]).is_none());
}

// ---------------------------------------------------------------------------
// Published and independent known-answer vectors.
// ---------------------------------------------------------------------------

#[test]
fn bip32_test_vector_1() {
    let seed = h("000102030405060708090a0b0c0d0e0f");
    let m = Bip32Secp256k1::root(&seed).unwrap();
    assert_eq!(m.k.to_vec(), h("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"));
    assert_eq!(m.cc.to_vec(), h("873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"));
    assert_eq!(Bip32Secp256k1::public_key(&m).unwrap(), h("0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"));
    let c = Bip32Secp256k1::hardened_child(&m, HARDENED).unwrap();
    assert_eq!(c.k.to_vec(), h("edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"));
    assert_eq!(c.cc.to_vec(), h("47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"));
    assert_eq!(Bip32Secp256k1::public_key(&c).unwrap(), h("035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56"));
}

#[test]
fn slip10_test_vector_1() {
    let m = Slip10Ed25519::root(&h("000102030405060708090a0b0c0d0e0f")).unwrap();
    assert_eq!(m.kl.to_vec(), h("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"));
    assert_eq!(m.c.to_vec(), h("90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"));
    let c = Slip10Ed25519::hardened_child(&m, HARDENED).unwrap();
    assert_eq!(c.kl.to_vec(), h("68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"));
    assert_eq!(c.c.to_vec(), h("8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69"));
    // Published SLIP-0010 public key of m/0H (without the 0x00 prefix).
    assert_eq!(
        Slip10Ed25519::public_key(&c).unwrap(),
        h("8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c")
    );
}

/// QBIP32 vectors of an independent implementation: m, m/0', m/0'/1 for SEED1.
#[test]
fn qbip32_independent_vectors() {
    let seed = h(SEED1);
    let s = qbip32::derive_root::<qbip32::Secp256k1>(&seed).unwrap();
    assert_eq!(s.ns.to_be_bytes().to_vec(), h("4953948fb5b7affcbf23a18a61c84dc63efe29a2a4cd96d47b652dcf69348df7"));
    assert_eq!(s.nw.to_be_bytes().to_vec(), h("3c67e2d57c2ed7e07aa9766ef258568c43f3eadf0c1dc8c0ee65f2ca65d9864c"));
    let c1 = Qbip32Secp256k1::hardened_child(&s, HARDENED).unwrap();
    assert_eq!(c1.ns.to_be_bytes().to_vec(), h("812fb6a5cef398ccf509b624ce81619f247720e4c50840397e6c4efa25fc5987"));
    assert_eq!(c1.nw.to_be_bytes().to_vec(), h("0d55f1296fc09fd7a1fe67a42d7a598329d40238318bc4262db997d54cb3d014"));
    let c2 = Qbip32Secp256k1::normal_child(&c1, 1).unwrap();
    assert_eq!(c2.ns.to_be_bytes().to_vec(), h("e3bbf32368365f0290f912003d909194da0889537c9a5290eea618facb77af5b"));
    assert_eq!(c2.nw.to_be_bytes().to_vec(), h("d9cc2d2edaa397cc96ee73bd0ccb6408032773aa3de3b3d71a9c688591d2ded7"));
    assert_eq!(Qbip32Secp256k1::public_key(&c2).unwrap(), h("0256006f761977deb2782696e672300c59195d95a59e18786002476ee88e40b099"));

    let e = qbip32::derive_root::<qbip32::Ed25519>(&seed).unwrap();
    assert_eq!(e.ns.to_le_bytes().to_vec(), h("88dbddd85273770b62aa8465d70ce8ff26c62587c9b10d54ac631536c1bb605b"));
    assert_eq!(Qbip32Ed25519::public_key(&e).unwrap(), h("129d24930f3c9514dc00621c2f7b86d0eb10e36fc7abfd1510ebcf91a2064498"));
    let e1 = Qbip32Ed25519::hardened_child(&e, HARDENED).unwrap();
    assert_eq!(e1.nw.to_le_bytes().to_vec(), h("79ded49f0be9843d3727eee5da0829b66d099904e93e2dafc3d076dd5d2d60e8"));
    let e2 = Qbip32Ed25519::normal_child(&e1, 1).unwrap();
    assert_eq!(e2.ns.to_le_bytes().to_vec(), h("4055a7912f16a797ebd086d519bac6c7b311f67241eb116b0fbcdd9dc3bb605b"));
    assert_eq!(e2.nw.to_le_bytes().to_vec(), h("71c6c07f9a04930deb93a5af221175b6e09a502a08bc45fb9e5749669cf4ec0a"));
    assert_eq!(e2.nc.to_le_bytes().to_vec(), h("3f92d89189bd57bd3a2b9a7791766ac24942c6606d1cf51448d4135e7ed2ff7e"));
    // QBIP32 non-hardened NW keeps SHA-256 (QBIP32 specification).
    let exp = sha256_parts(&[&e1.nw.to_be_bytes(), &1u32.to_be_bytes()]);
    assert_eq!(e2.nw.to_be_bytes(), exp);
}

// ---------------------------------------------------------------------------
// QBIP-32 specification vectors and rules.
// ---------------------------------------------------------------------------

/// Derive `path` from `seed` with the reference, step by step.
fn qbip32_derive<S: Scheme>(seed: &[u8], path: &[u32]) -> S::Node {
    let mut n = S::root(seed).unwrap();
    for &x in path {
        n = if x >= HARDENED { S::hardened_child(&n, x) } else { S::normal_child(&n, x) }.unwrap();
    }
    n
}

fn check_spec_vectors<C: qbip32::Curve>(cases: &[spec_vectors::SpecCase]) -> usize {
    let mut checked = 0;
    for case in cases {
        let seed = h(case.seed);
        for node in case.nodes {
            let n = qbip32_derive::<Qbip32<C>>(&seed, node.path);
            let z = &node.zkposp;
            assert_eq!(hex::encode(C::enc(&n.ns)), z.scalar, "scalar {:x?}", node.path);
            assert_eq!(hex::encode(C::enc(&n.nw)), z.witness, "witness {:x?}", node.path);
            assert_eq!(hex::encode(C::enc(&n.nc)), z.chain_code, "chain code {:x?}", node.path);
            assert_eq!(hex::encode(Qbip32::<C>::public_key(&n).unwrap()), z.public_key, "public key {:x?}", node.path);
            // Where the specification and the security change must agree.
            let all_hardened = node.path.iter().all(|&x| x >= HARDENED);
            let first_normal = node.path.iter().position(|&x| x < HARDENED).unwrap_or(node.path.len());
            let same_keys = node.path[first_normal..].iter().all(|&x| x < HARDENED);
            if all_hardened {
                assert_eq!(z.witness, node.spec.witness, "{:x?}", node.path);
            }
            if same_keys {
                assert_eq!(z.scalar, node.spec.scalar, "{:x?}", node.path);
                assert_eq!(z.chain_code, node.spec.chain_code, "{:x?}", node.path);
                assert_eq!(z.public_key, node.spec.public_key, "{:x?}", node.path);
            }
            checked += 1;
        }
    }
    checked
}

/// All secp256k1 and Ed25519 vectors of the QBIP-32 specification (64-byte
/// seeds, both seeds, every node).
#[test]
fn qbip32_specification_vectors() {
    assert_eq!(check_spec_vectors::<qbip32::Secp256k1>(spec_vectors::SECP256K1), 12);
    assert_eq!(check_spec_vectors::<qbip32::Ed25519>(spec_vectors::ED25519), 12);
}

/// Ed25519 root of seed 2 of the specification: bit 253 of the raw scalar is
/// set, and the root clears it (the seed is valid).
#[test]
fn qbip32_ed25519_root_clears_bit_253() {
    let seed = h(spec_vectors::ED25519[1].seed);
    let raw = hash768(&seed, b"QBIP-32: ed25519");
    assert_ne!(raw[31] & 0x20, 0, "bit 253 of the raw scalar is not set");
    let n = qbip32::derive_root::<qbip32::Ed25519>(&seed).unwrap();
    let ns = n.ns.to_le_bytes();
    assert_eq!(ns[31] & 0xe0, 0x40);
    assert_eq!(ns[0] & 7, 0);
    assert_eq!(ns[1..31], raw[1..31]);
}

/// Seeds have 32 bytes or more.
#[test]
fn qbip32_seed_lengths() {
    for len in [0usize, 16, 31] {
        assert!(qbip32::derive_root::<qbip32::Secp256k1>(&vec![7u8; len]).is_none(), "{len} bytes accepted");
        assert!(qbip32::derive_root::<qbip32::Ed25519>(&vec![7u8; len]).is_none(), "{len} bytes accepted");
    }
    for len in [32usize, 33, 64, 100] {
        assert!(qbip32::derive_root::<qbip32::Secp256k1>(&vec![7u8; len]).is_some(), "{len} bytes rejected");
        assert!(qbip32::derive_root::<qbip32::Ed25519>(&vec![7u8; len]).is_some(), "{len} bytes rejected");
    }
}

/// A test curve equal to secp256k1 except that it rejects every root scalar
/// and every T_S whose first byte is odd, so that the retry loops run.
struct OddRejects;

impl qbip32::Curve for OddRejects {
    const TAG: &'static str = "secp256k1";
    const PK_LEN: usize = 33;
    fn enc(u: &qbip32::U256) -> [u8; 32] {
        qbip32::Secp256k1::enc(u)
    }
    fn dec(b: &[u8; 32]) -> qbip32::U256 {
        qbip32::Secp256k1::dec(b)
    }
    fn root_scalar(raw: &[u8; 32]) -> Option<[u8; 32]> {
        if raw[0] & 1 == 1 { None } else { qbip32::Secp256k1::root_scalar(raw) }
    }
    fn is_valid_tweak(ts: &[u8; 32]) -> bool {
        ts[0] & 1 == 0 && qbip32::Secp256k1::is_valid_tweak(ts)
    }
    fn accept_child(ns: &[u8; 32], hardened: bool) -> bool {
        qbip32::Secp256k1::accept_child(ns, hardened)
    }
    fn child_scalar(ns_par: &[u8; 32], ts: &[u8; 32]) -> Option<[u8; 32]> {
        qbip32::Secp256k1::child_scalar(ns_par, ts)
    }
    fn is_valid_scalar(ns: &[u8; 32]) -> bool {
        qbip32::Secp256k1::is_valid_scalar(ns)
    }
    fn pubkey(ns: &[u8; 32]) -> Option<Vec<u8>> {
        qbip32::Secp256k1::pubkey(ns)
    }
}

/// The retry rules of the specification, written out step by step:
/// S := N for the root, T := HASH768(NC, T) for a tweak.
#[test]
fn qbip32_retry_rules() {
    use qbip32::Curve;
    let tag = b"QBIP-32: secp256k1";
    // Root: the first seed whose first output is rejected.
    let (seed, (rnode, retries)) = (0u8..=255)
        .map(|i| [i; 32])
        .map(|s| (s, qbip32::derive_root_counted::<OddRejects>(&s).unwrap()))
        .find(|(_, (_, r))| *r > 0)
        .unwrap();
    let mut key = seed.to_vec();
    let mut t = hash768(&key, tag);
    for _ in 0..retries {
        assert_eq!(t[0] & 1, 1);
        key = t.to_vec();
        t = hash768(&key, tag);
    }
    assert_eq!(t[0] & 1, 0);
    assert_eq!(rnode.ns.to_be_bytes(), t[0..32]);
    assert_eq!(rnode.nc.to_be_bytes(), t[64..96]);

    // Tweak: the first hardened index whose first tweak is rejected.
    let root = qbip32::derive_root::<OddRejects>(&seed).unwrap();
    let x = (HARDENED..)
        .find(|&x| qbip32::tweak_retries::<OddRejects>(&root, None, x).unwrap() > 0)
        .unwrap();
    let n = qbip32::tweak_retries::<OddRejects>(&root, None, x).unwrap();
    let nc = root.nc.to_be_bytes();
    let mut data = root.ns.to_be_bytes().to_vec();
    data.extend_from_slice(&root.nw.to_be_bytes());
    data.extend_from_slice(&x.to_be_bytes());
    let mut t = hash768(&nc, &data);
    for _ in 0..n {
        assert_eq!(t[0] & 1, 1);
        t = hash768(&nc, &t);
    }
    let child = qbip32::derive_hardened_child::<OddRejects>(&root, x).unwrap();
    assert_eq!(child.nc.to_be_bytes(), t[64..96]);
    let tw = qbip32::U256::from_be_bytes(t[32..64].try_into().unwrap());
    assert_eq!(child.nw, root.nw.wrapping_add(tw));
    // Non-hardened: the same rule on K_par || <x>_4.
    let pk = qbip32::Secp256k1::pubkey(&root.ns.to_be_bytes()).unwrap();
    let x = (0u32..)
        .find(|&x| qbip32::tweak_retries::<OddRejects>(&root, Some(&pk), x).unwrap() > 0)
        .unwrap();
    let n = qbip32::tweak_retries::<OddRejects>(&root, Some(&pk), x).unwrap();
    let mut data = pk.clone();
    data.extend_from_slice(&x.to_be_bytes());
    let mut t = hash768(&nc, &data);
    for _ in 0..n {
        t = hash768(&nc, &t);
    }
    let child = qbip32::derive_standard_child_with_pk::<OddRejects>(&root, &pk, x).unwrap();
    assert_eq!(child.nc.to_be_bytes(), t[64..96]);
}

/// The relations accept only the first attempt: a node that needs a retry
/// has no witness (`Scheme`), while the specification functions derive it.
#[test]
fn qbip32_relations_take_first_attempt_only() {
    let (seed, root) = (0u8..=255)
        .map(|i| [i; 32])
        .find_map(|s| qbip32::derive_root_counted::<OddRejects>(&s).filter(|(_, r)| *r > 0).map(|(n, _)| (s, n)))
        .unwrap();
    assert!(Qbip32::<OddRejects>::root(&seed).is_none());
    let x = (HARDENED..).find(|&x| qbip32::tweak_retries::<OddRejects>(&root, None, x).unwrap() > 0).unwrap();
    assert!(qbip32::derive_hardened_child::<OddRejects>(&root, x).is_some());
    assert!(Qbip32::<OddRejects>::hardened_child(&root, x).is_none());
    let y = (HARDENED..).find(|&x| qbip32::tweak_retries::<OddRejects>(&root, None, x).unwrap() == 0).unwrap();
    assert_eq!(Qbip32::<OddRejects>::hardened_child(&root, y), qbip32::derive_hardened_child::<OddRejects>(&root, y));
}

/// Ed25519 tweak checks of the specification: T_S[0..28] and T_W not zero;
/// NS_child mod l != 0 only at a non-hardened step.
#[test]
fn qbip32_ed25519_tweak_checks() {
    use qbip32::Curve;
    let mut ts = [0u8; 32];
    ts[28..].copy_from_slice(&[1, 2, 3, 4]);
    assert!(!qbip32::Ed25519::is_valid_tweak(&ts), "T_S[0..28] = 0 accepted");
    ts[27] = 1;
    assert!(qbip32::Ed25519::is_valid_tweak(&ts));
    let l: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    assert!(!qbip32::Ed25519::accept_child(&l, false));
    assert!(qbip32::Ed25519::accept_child(&l, true));
}

// ---------------------------------------------------------------------------
// Hash choices of this project.
// ---------------------------------------------------------------------------

#[test]
fn witness_chain_uses_keccak() {
    let seed = h(SEED1);
    let m = Bip32Secp256k1::root(&seed).unwrap();
    assert_eq!(m.w, keccak256_parts(&[bip32_secp256k1::TAG_ROOT, &seed]));
    assert_ne!(m.w, sha256_parts(&[bip32_secp256k1::TAG_ROOT, &seed]));
    let c = Bip32Secp256k1::hardened_child(&m, HARDENED).unwrap();
    assert_eq!(c.w, keccak256_parts(&[bip32_secp256k1::TAG_HARDENED, &m.k, &m.cc, &HARDENED.to_be_bytes()]));
    let n = Bip32Secp256k1::normal_child(&c, 7).unwrap();
    assert_eq!(n.w, keccak256_parts(&[&c.w, &7u32.to_be_bytes()]));

    let r = Bip32Ed25519::root(&SEED_ED).unwrap();
    assert_eq!(r.cc, sha256_parts(&[&[0x01], &SEED_ED]), "c0 stays SHA-256");
    assert_eq!(r.w, keccak256_parts(&[bip32_ed25519::TAG_ROOT, &SEED_ED]));
    let hc = Bip32Ed25519::hardened_child(&r, HARDENED | 44).unwrap();
    let idx = (HARDENED | 44).to_le_bytes();
    assert_eq!(hc.w, keccak256_parts(&[bip32_ed25519::TAG_HARDENED, &r.kl, &r.kr, &r.cc, &idx]));
    let nc = Bip32Ed25519::normal_child(&hc, 5).unwrap();
    assert_eq!(nc.w, keccak256_parts(&[&hc.w, &5u32.to_le_bytes()]));
}

#[test]
fn keccak_is_not_sha3() {
    // Keccak-256("") (original padding) vs SHA3-256("").
    assert_eq!(keccak256(b"").to_vec(), h("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"));
}

// ---------------------------------------------------------------------------
// Negative cases: invalid witnesses are rejected.
// ---------------------------------------------------------------------------

#[test]
fn bip32_ed25519_root_rejects_bit_253() {
    let seed = [7u8; 32];
    assert_ne!(sha512(&seed)[31] & 0b0010_0000, 0);
    assert!(Bip32Ed25519::root(&seed).is_none());
    let full_in = FullInput { seed: seed.to_vec(), p: 0, indices: vec![] };
    assert_eq!(full::<Bip32Ed25519>(&full_in), Err(RelationError::InvalidSeed));
}

fn negative_cases<S: Scheme>(seed: &[u8]) {
    let n = nodes::<S>(seed);
    let parent = n[2].clone();
    let ai = |anchor_index, suffix: Vec<u32>| AnchorInput { parent: parent.clone(), anchor_index, suffix };

    assert_eq!(hard::<S>(&ai(0, vec![])), Err(RelationError::AnchorNotHardened));
    assert_eq!(hard::<S>(&ai(HARDENED, vec![0])), Err(RelationError::HardSuffixNotEmpty));
    assert_eq!(pruned::<S>(&ai(HARDENED, vec![])), Err(RelationError::PrunedSuffixEmpty));
    assert_eq!(pruned::<S>(&ai(HARDENED, vec![0, HARDENED])), Err(RelationError::SuffixIndexHardened));

    // A different parent or index gives a different statement.
    let good = pruned::<S>(&ai(HARDENED, vec![0, 0])).unwrap();
    assert_ne!(pruned::<S>(&ai(HARDENED | 1, vec![0, 0])).unwrap(), good);
    assert_ne!(pruned::<S>(&ai(HARDENED, vec![0, 1])).unwrap(), good);
    let other = AnchorInput { parent: n[1].clone(), anchor_index: HARDENED, suffix: vec![0, 0] };
    assert_ne!(pruned::<S>(&other).unwrap(), good);

    // Full path: p must fit and the prefix must be hardened, the suffix not.
    let fi = |p, indices: Vec<u32>| FullInput { seed: seed.to_vec(), p, indices };
    assert_eq!(full::<S>(&fi(6, BIP44.to_vec())), Err(RelationError::PrefixLongerThanPath));
    assert_eq!(full::<S>(&fi(4, BIP44.to_vec())), Err(RelationError::PrefixIndexNotHardened));
    assert_eq!(full::<S>(&fi(2, BIP44.to_vec())), Err(RelationError::SuffixIndexHardened));

    // Post-Q-day: one public key per non-hardened step; a wrong key changes
    // the derivation, and the verifier check rejects tampered statements.
    let pk3 = S::public_key(&n[3]).unwrap();
    let pk4 = S::public_key(&n[4]).unwrap();
    let qi = |pks: Vec<Vec<u8>>| QdayInput { parent: parent.clone(), anchor_index: HARDENED, suffix: vec![0, 0], parent_pks: pks };
    assert_eq!(qday_pruned::<S>(&qi(vec![pk3.clone()])), Err(RelationError::PublicKeyCount));
    let qs = qday_pruned::<S>(&qi(vec![pk3.clone(), pk4.clone()])).unwrap();
    let leaf = S::public_key(&n[5]).unwrap();
    assert!(qday_check_keys::<S>(&qs.ns, &qs.pub_keys, &leaf));
    // wrong parent key: the relation still runs (no scalar multiplication),
    // but the verifier check fails.
    let bad = qday_pruned::<S>(&qi(vec![pk4.clone(), pk4.clone()])).unwrap();
    assert!(!qday_check_keys::<S>(&bad.ns, &bad.pub_keys, &leaf));
    // tampered scalar, tampered key, wrong leaf, wrong lengths.
    let mut t = qs.clone();
    t.ns[1][5] ^= 1;
    assert!(!qday_check_keys::<S>(&t.ns, &t.pub_keys, &leaf));
    let mut t = qs.clone();
    t.pub_keys[0] = pk4.clone();
    assert!(!qday_check_keys::<S>(&t.ns, &t.pub_keys, &leaf));
    assert!(!qday_check_keys::<S>(&qs.ns, &qs.pub_keys, &pk4));
    assert!(!qday_check_keys::<S>(&qs.ns[..2], &qs.pub_keys, &leaf));

    // Signing: wrong h, wrong w, wrong M.
    let w = S::witness_key(&n[5]);
    let m = h32(MSG);
    let mut si = sign_input(&w, &m);
    si.h[0] ^= 1;
    assert_eq!(sign(&si), Err(RelationError::SignHashMismatch));
    let mut si = sign_input(&w, &m);
    si.m[0] ^= 1;
    assert_eq!(sign(&si), Err(RelationError::SignHashMismatch));
    // The order is w || M, not M || w.
    let swapped = SignInput { m, w, h: keccak256_parts(&[&m, &w]) };
    assert_eq!(sign(&swapped), Err(RelationError::SignHashMismatch));
    // A signing proof for another witness key does not match h_w.
    let other_w = S::witness_key(&n[4]);
    let ss = sign(&sign_input(&other_w, &m)).unwrap();
    assert!(!same_binding(&good.h_w, &ss));
}

#[test]
fn negative_qbip32_secp256k1() {
    negative_cases::<Qbip32Secp256k1>(&h(SEED_QS));
}

#[test]
fn negative_qbip32_ed25519() {
    negative_cases::<Qbip32Ed25519>(&SEED_QE);
}

#[test]
fn negative_bip32_secp256k1() {
    negative_cases::<Bip32Secp256k1>(&h(SEED1));
}

#[test]
fn negative_bip32_ed25519() {
    negative_cases::<Bip32Ed25519>(&SEED_ED);
}

/// The non-hardened free-parent-witness counterexample does not apply to the
/// reference: the leaf witness key depends on the parent witness key, so a
/// different parent witness key gives a different h_w with the same K_leaf.
#[test]
fn nonhardened_witness_depends_on_parent_witness() {
    let n = nodes::<Bip32Secp256k1>(&h(SEED1));
    let mut fake = n[4];
    fake.w[0] ^= 1;
    let a = Bip32Secp256k1::normal_child(&n[4], 0).unwrap();
    let b = Bip32Secp256k1::normal_child(&fake, 0).unwrap();
    assert_eq!(a.k, b.k);
    assert_ne!(keccak256(&a.w), keccak256(&b.w));

    let q = nodes::<Qbip32Secp256k1>(&h(SEED_QS));
    let mut fake = q[4].clone();
    fake.nw.0[0] ^= 1;
    let a = Qbip32Secp256k1::normal_child(&q[4], 0).unwrap();
    let b = Qbip32Secp256k1::normal_child(&fake, 0).unwrap();
    assert_eq!(a.ns, b.ns);
    assert_ne!(a.nw, b.nw);
}

// ---------------------------------------------------------------------------
// Domains of the QBIP32 seed and scalars (paper, QBIP32 section).
// ---------------------------------------------------------------------------

/// The relations take QBIP32 seeds of 32 bytes or more.
#[test]
fn qbip32_relation_seed_lengths() {
    let short = FullInput { seed: vec![1u8; 31], p: 3, indices: BIP44.to_vec() };
    assert_eq!(full::<Qbip32Secp256k1>(&short), Err(RelationError::InvalidSeed));
    assert_eq!(full::<Qbip32Ed25519>(&short), Err(RelationError::InvalidSeed));
    let long = FullInput { seed: h(SEED1), p: 3, indices: BIP44.to_vec() };
    assert!(full::<Qbip32Secp256k1>(&long).is_ok());
    assert!(full::<Qbip32Ed25519>(&long).is_ok());
}

/// QBIP32-Ed25519: the anchor parent must be a multiple of 8.
#[test]
fn qbip32_ed25519_parent_multiple_of_8() {
    let n = nodes::<Qbip32Ed25519>(&SEED_QE);
    assert!(Qbip32Ed25519::hardened_child(&n[2], HARDENED).is_some());
    for bit in 0..3 {
        let mut bad = n[2].clone();
        bad.ns.0[0] ^= 1 << bit;
        assert!(Qbip32Ed25519::hardened_child(&bad, HARDENED).is_none(), "bit {bit}");
        assert!(Qbip32Ed25519::normal_child_with_pk(&bad, &Qbip32Ed25519::public_key(&n[2]).unwrap(), 0).is_none(), "bit {bit}");
        let ai = AnchorInput { parent: bad, anchor_index: HARDENED, suffix: vec![] };
        assert_eq!(hard::<Qbip32Ed25519>(&ai), Err(RelationError::NoValidKey));
    }
    // A multiple of l is rejected too.
    let mut bad = n[2].clone();
    bad.ns = qbip32::U256([0; 4]);
    assert!(Qbip32Ed25519::hardened_child(&bad, HARDENED).is_none());
}

/// QBIP32-Ed25519: NS + 8·T_S[0..28] is an integer addition; a result of
/// 2^256 or more is rejected (no reduction mod 2^256).
#[test]
fn qbip32_ed25519_child_scalar_does_not_wrap() {
    use qbip32::Curve;
    // 2^256 - 8 is a multiple of 8 and not a multiple of l.
    let top = [0xf8u8].iter().chain([0xffu8; 31].iter()).copied().collect::<Vec<u8>>();
    let top: [u8; 32] = top.try_into().unwrap();
    assert!(qbip32::Ed25519::is_valid_scalar(&top));
    let mut ts = [0u8; 32];
    ts[0] = 1;
    assert_eq!(qbip32::Ed25519::child_scalar(&top, &ts), None);
    // No overflow at the boundary: (2^256 - 16) + 8 = 2^256 - 8.
    let mut below = top;
    below[0] = 0xf0;
    assert_eq!(qbip32::Ed25519::child_scalar(&below, &ts), Some(top));
    // A whole step from such a parent: almost every tweak overflows.
    let mut n = nodes::<Qbip32Ed25519>(&SEED_QE)[2].clone();
    n.ns = qbip32::U256::from_le_bytes(&top);
    assert!(Qbip32Ed25519::hardened_child(&n, HARDENED).is_none());
}

/// QBIP32-secp256k1: the anchor parent must satisfy 0 < NS < n.
#[test]
fn qbip32_secp256k1_parent_range() {
    let n = nodes::<Qbip32Secp256k1>(&h(SEED_QS));
    let mut bad = n[2].clone();
    bad.ns = qbip32::U256([0; 4]);
    assert!(Qbip32Secp256k1::hardened_child(&bad, HARDENED).is_none());
    bad.ns = qbip32::U256::from_be_bytes(&qbip32::SECP_N);
    assert!(Qbip32Secp256k1::hardened_child(&bad, HARDENED).is_none());
}

/// BIP32-Ed25519: the anchor parent kL must be a multiple of 8.
#[test]
fn bip32_ed25519_parent_multiple_of_8() {
    let n = nodes::<Bip32Ed25519>(&SEED_ED);
    assert!(Bip32Ed25519::hardened_child(&n[2], HARDENED).is_some());
    let pk = Bip32Ed25519::public_key(&n[2]).unwrap();
    for bit in 0..3 {
        let mut bad = n[2];
        bad.kl[0] ^= 1 << bit;
        assert!(Bip32Ed25519::hardened_child(&bad, HARDENED).is_none(), "bit {bit}");
        assert!(Bip32Ed25519::normal_child_with_pk(&bad, &pk, 0).is_none(), "bit {bit}");
        let ai = AnchorInput { parent: bad, anchor_index: HARDENED, suffix: vec![] };
        assert_eq!(hard::<Bip32Ed25519>(&ai), Err(RelationError::NoValidKey));
    }
}

/// BIP32-Ed25519: kL + 8·Z[0:28] is an integer addition; a result of 2^256 or
/// more is rejected (no reduction mod 2^256).
#[test]
fn bip32_ed25519_child_kl_does_not_wrap() {
    // 2^256 - 8: a multiple of 8.
    let mut top = [0xffu8; 32];
    top[0] = 0xf8;
    let mut z = [0u8; 28];
    z[0] = 1;
    assert_eq!(crate::bip32_ed25519::add_mul8_le(&top, &z), None);
    // No overflow at the boundary: (2^256 - 16) + 8 = 2^256 - 8.
    let mut below = top;
    below[0] = 0xf0;
    assert_eq!(crate::bip32_ed25519::add_mul8_le(&below, &z), Some(top));
    // A whole hardened step from such a parent overflows unless Z[0:28] = 0.
    let mut p = nodes::<Bip32Ed25519>(&SEED_ED)[2];
    p.kl = top;
    assert!(Bip32Ed25519::hardened_child(&p, HARDENED).is_none());
}

