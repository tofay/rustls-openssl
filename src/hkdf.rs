use crate::hash::Algorithm as HashAlgorithm;
use crate::hmac::Hmac;
use openssl::error::ErrorStack;
use rustls::crypto::hash::Hash as _;
use rustls::crypto::hmac::{Hmac as _, Tag};
use rustls::crypto::tls13::{
    Hkdf as RustlsHkdf, HkdfExpander as RustlsHkdfExpander, OkmBlock, OutputLengthError,
};
use zeroize::Zeroize;

#[cfg(ossl300)]
use crate::openssl_internal::Kdf;
use crate::openssl_internal::MAX_MD_SIZE;
#[cfg(not(ossl300))]
use openssl::pkey::Id;
#[cfg(not(ossl300))]
use openssl::pkey_ctx::{HkdfMode, PkeyCtx, PkeyCtxRef};
#[cfg(ossl300)]
use std::ffi::CStr;
#[cfg(ossl300)]
use std::sync::OnceLock;

/// The HKDF implementation, fetched once. A failed fetch is not cached.
#[cfg(ossl300)]
fn hkdf() -> Result<&'static Kdf, ErrorStack> {
    static HKDF: OnceLock<Kdf> = OnceLock::new();
    if let Some(kdf) = HKDF.get() {
        return Ok(kdf);
    }
    let kdf = Kdf::fetch(crate::primed_lib_ctx(), c"HKDF")?;
    Ok(HKDF.get_or_init(|| kdf))
}

#[cfg(ossl300)]
fn digest(hash: HashAlgorithm) -> &'static CStr {
    match hash {
        HashAlgorithm::SHA256 => c"SHA256",
        HashAlgorithm::SHA384 => c"SHA384",
        HashAlgorithm::SHA512 => c"SHA512",
    }
}

#[cfg(ossl300)]
fn extract(
    hash: HashAlgorithm,
    secret: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    hkdf()?.hkdf_extract(digest(hash), secret, salt, out)
}

#[cfg(not(ossl300))]
fn extract(
    hash: HashAlgorithm,
    secret: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_mode(HkdfMode::EXTRACT_ONLY)?;
    ctx.set_hkdf_md(hash.mdref()?)?;
    ctx.set_hkdf_key(secret)?;
    ctx.set_hkdf_salt(salt)?;
    ctx.derive(Some(out))?;
    Ok(())
}

#[cfg(ossl300)]
fn expand(
    hash: HashAlgorithm,
    prk: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    hkdf()?.hkdf_expand(digest(hash), prk, &info.concat(), out)
}

#[cfg(not(ossl300))]
fn expand(
    hash: HashAlgorithm,
    prk: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ErrorStack> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_mode(HkdfMode::EXPAND_ONLY)?;
    ctx.set_hkdf_md(hash.mdref()?)?;
    ctx.set_hkdf_key(prk)?;
    add_hkdf_info(&mut ctx, info)?;
    ctx.derive(Some(out))?;
    Ok(())
}

#[cfg(not(ossl300))]
fn add_hkdf_info<T>(ctx: &mut PkeyCtxRef<T>, info: &[&[u8]]) -> Result<(), ErrorStack> {
    #[cfg(bugged_add_hkdf_info)]
    let bugged_version = true;

    #[cfg(not(bugged_add_hkdf_info))]
    let bugged_version = false;

    if bugged_version || crate::fips::enabled() {
        // Concatenate the info strings to work around
        // https://github.com/openssl/openssl/issues/23448
        ctx.add_hkdf_info(&info.concat())
    } else {
        for info in info {
            ctx.add_hkdf_info(info)?;
        }
        Ok(())
    }
}

/// HKDF implementation using HMAC with the specified Hash Algorithm
pub(crate) struct Hkdf(pub(crate) HashAlgorithm);

struct HkdfExpander {
    private_key: [u8; MAX_MD_SIZE],
    size: usize,
    hash: HashAlgorithm,
}

impl RustlsHkdf for Hkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn RustlsHkdfExpander> {
        let hash_size = self.0.output_len();
        let secret = [0u8; MAX_MD_SIZE];
        self.extract_from_secret(salt, &secret[..hash_size])
    }

    fn extract_from_secret(
        &self,
        salt: Option<&[u8]>,
        secret: &[u8],
    ) -> Box<dyn RustlsHkdfExpander> {
        let hash_size = self.0.output_len();
        let zero_salt = [0u8; MAX_MD_SIZE];
        let salt = salt.unwrap_or(&zero_salt[..hash_size]);
        let mut private_key = [0u8; MAX_MD_SIZE];
        extract(self.0, secret, salt, &mut private_key[..hash_size]).expect("HKDF-Extract failed");

        Box::new(HkdfExpander {
            private_key,
            size: hash_size,
            hash: self.0,
        })
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn RustlsHkdfExpander> {
        let okm = okm.as_ref();
        let mut private_key = [0u8; MAX_MD_SIZE];
        private_key[..okm.len()].copy_from_slice(okm);
        Box::new(HkdfExpander {
            private_key,
            size: okm.len(),
            hash: self.0,
        })
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        Hmac(self.0).with_key(key.as_ref()).sign(&[message])
    }

    fn fips(&self) -> bool {
        crate::fips::enabled()
    }
}

impl RustlsHkdfExpander for HkdfExpander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        expand(self.hash, &self.private_key[..self.size], info, output)
            .map_err(|_: ErrorStack| OutputLengthError)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut output = [0u8; MAX_MD_SIZE];
        let len = self.hash_len();

        self.expand_slice(info, &mut output[..len])
            .expect("HKDF-Expand failed");
        OkmBlock::new(&output[..len])
    }

    fn hash_len(&self) -> usize {
        self.hash.output_len()
    }
}

impl Drop for HkdfExpander {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

#[cfg(test)]
mod test {
    use rustls::crypto::tls13::Hkdf;
    use wycheproof::{TestResult, hkdf::TestName};

    fn test_hkdf(hkdf: &dyn Hkdf, test_name: TestName) {
        let test_set = wycheproof::hkdf::TestSet::load(test_name).unwrap();

        for test_group in test_set.test_groups {
            for test in test_group.tests {
                let prk_expander = hkdf.extract_from_secret(Some(&test.salt), &test.ikm);

                let mut okm = vec![0; test.size];
                let res = prk_expander.expand_slice(&[&test.info], &mut okm);

                match &test.result {
                    TestResult::Acceptable | TestResult::Valid => {
                        assert!(res.is_ok());
                        assert_eq!(okm[..], test.okm[..], "Failed test: {}", test.comment);
                    }
                    TestResult::Invalid => assert!(res.is_err(), "Failed test: {}", test.comment),
                }
            }
        }
    }

    #[test]
    fn hkdf_sha256() {
        let suite = crate::cipher_suite::TLS13_AES_128_GCM_SHA256;
        let hkdf = suite.tls13().unwrap().hkdf_provider;
        test_hkdf(hkdf, TestName::HkdfSha256);
    }

    #[test]
    fn hkdf_sha384() {
        let suite = crate::cipher_suite::TLS13_AES_256_GCM_SHA384;
        let hkdf = suite.tls13().unwrap().hkdf_provider;
        test_hkdf(hkdf, TestName::HkdfSha384);
    }

    #[test]
    fn info_parts_are_concatenated() {
        let hkdf = crate::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap()
            .hkdf_provider;
        let expander = hkdf.extract_from_secret(Some(b"salt"), b"secret");
        let mut split = [0u8; 42];
        let mut joined = [0u8; 42];
        expander
            .expand_slice(&[b"ab", b"", b"cd"], &mut split)
            .unwrap();
        expander.expand_slice(&[b"abcd"], &mut joined).unwrap();
        assert_eq!(split, joined);
    }

    #[test]
    fn output_longer_than_255_blocks_is_refused() {
        let hkdf = crate::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap()
            .hkdf_provider;
        let expander = hkdf.extract_from_secret(None, b"secret");
        let mut out = vec![0u8; 255 * 32 + 1];
        assert!(expander.expand_slice(&[b"info"], &mut out).is_err());
        assert!(expander.expand_slice(&[b"info"], &mut out[1..]).is_ok());
    }
}
