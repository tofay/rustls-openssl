//! Test support, shared by the unit tests and the integration tests.
//!
//! `tests/it.rs` includes this file with `#[path]`, so use only `rustls_openssl`'s public API.

// Not every test binary uses everything here.
#![allow(dead_code)]

use openssl::pkey::{PKey, Private};

/// Poison the default library context with a canary property query.
#[cfg(all(feature = "ossl-context", ossl300))]
fn restrict_default_lib_ctx() {
    use openssl_sys::OSSL_LIB_CTX;
    use std::ffi::{CString, c_char};
    use std::ptr;

    unsafe extern "C" {
        fn EVP_set_default_properties(libctx: *mut OSSL_LIB_CTX, propq: *const c_char) -> i32;
    }

    let propq = CString::new("provider=rustls-openssl-canary").unwrap();
    let rc = unsafe { EVP_set_default_properties(ptr::null_mut(), propq.as_ptr()) };
    if rc != 1 {
        panic!("failed to restrict the default library context");
    }
}

/// The library context for the tests.
///
/// The default context is restricted, by property query, to a provider that does not exist, so
/// any fetch from it fails. OpenSSL activates the `default` provider in the new context on first
/// use.
#[cfg(all(feature = "ossl-context", ossl300))]
pub fn global_lib_ctx() -> openssl::lib_ctx::LibCtx {
    use openssl::cipher::Cipher;
    use openssl::lib_ctx::LibCtx;

    let ctx = LibCtx::new().expect("failed to create a library context");
    restrict_default_lib_ctx();
    assert!(Cipher::fetch(Some(&ctx), "AES-128-GCM", None).is_ok());
    assert!(Cipher::fetch(None, "AES-256-GCM", None).is_err());
    ctx
}

/// A fixed Ed25519 key, and its public half, imported into the global library context.
///
/// Not from rcgen, whose PKCS#8 v2 Ed25519 keys OpenSSL cannot read
/// (<https://github.com/openssl/openssl/issues/10468>).
#[cfg(ossl300)]
pub fn ed25519_key_pair() -> (PKey<Private>, Vec<u8>) {
    use openssl::pkey::KeyType;

    let key = PKey::private_key_from_raw_bytes_ex(
        rustls_openssl::get_global_lib_ctx(),
        KeyType::ED25519,
        None,
        &[7u8; 32],
    )
    .expect("failed to import an Ed25519 key");
    let public = key
        .raw_public_key()
        .expect("failed to export the Ed25519 public key");
    (key, public)
}

/// As above, for OpenSSL before 3.0, which has no library context to import into.
#[cfg(not(ossl300))]
#[allow(clippy::disallowed_methods)]
pub fn ed25519_key_pair() -> (PKey<Private>, Vec<u8>) {
    let key = PKey::generate_ed25519().expect("failed to generate an Ed25519 key");
    let public = key
        .raw_public_key()
        .expect("failed to export the Ed25519 public key");
    (key, public)
}

/// The `subjectPublicKey` of an SPKI, which is what `verify_signature` is given: a PKCS#1
/// `RSAPublicKey` for RSA, an uncompressed SEC1 point for EC.
pub fn public_key_payload_from_spki(spki: &[u8]) -> Vec<u8> {
    /// One DER TLV: the tag, the length header, and the rest of the input.
    fn read_tlv(input: &[u8], tag: u8) -> (Vec<u8>, &[u8]) {
        assert_eq!(
            input.first(),
            Some(&tag),
            "expected DER tag {tag:#x}, got {input:?}"
        );
        let (len, header_len) = match input.get(1) {
            Some(&len) if len < 0x80 => (len as usize, 2),
            Some(&0x81) => (*input.get(2).expect("truncated DER length") as usize, 3),
            Some(&0x82) => (
                u16::from_be_bytes([
                    *input.get(2).expect("truncated DER length"),
                    *input.get(3).expect("truncated DER length"),
                ]) as usize,
                4,
            ),
            other => panic!("unsupported DER length header: {other:?}"),
        };
        let content = input
            .get(header_len..header_len + len)
            .expect("truncated DER value")
            .to_vec();
        (content, &input[header_len + len..])
    }

    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    let (contents, rest) = read_tlv(spki, 0x30);
    assert!(
        rest.is_empty(),
        "trailing data after the SubjectPublicKeyInfo"
    );
    let (algorithm, rest) = read_tlv(&contents, 0x30);
    assert!(!algorithm.is_empty(), "empty AlgorithmIdentifier");
    let (subject_public_key, rest) = read_tlv(rest, 0x03);
    assert!(rest.is_empty(), "trailing data after the subjectPublicKey");

    // The first content octet of a BIT STRING is the count of unused bits, which is zero for
    // every key encoding.
    assert_eq!(
        subject_public_key.first(),
        Some(&0),
        "expected no unused bits in the subjectPublicKey"
    );
    subject_public_key[1..].to_vec()
}
