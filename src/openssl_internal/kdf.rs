//! KDFs, via OpenSSL's `EVP_KDF` interface, for 3.0 and later.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;

use foreign_types::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::lib_ctx::LibCtxRef;
use openssl_sys::{
    EVP_KDF, EVP_KDF_CTX, EVP_KDF_CTX_free, EVP_KDF_CTX_new, EVP_KDF_derive, EVP_KDF_fetch,
    EVP_KDF_free, OSSL_PARAM, OSSL_PARAM_construct_end,
};

use super::{cvt, cvt_p};

unsafe extern "C" {
    fn OSSL_PARAM_construct_int(key: *const c_char, buf: *mut c_int) -> OSSL_PARAM;
    fn OSSL_PARAM_construct_utf8_string(
        key: *const c_char,
        buf: *mut c_char,
        bsize: usize,
    ) -> OSSL_PARAM;
    fn OSSL_PARAM_construct_octet_string(
        key: *const c_char,
        buf: *mut c_void,
        bsize: usize,
    ) -> OSSL_PARAM;
}

const OSSL_KDF_PARAM_MODE: &CStr = c"mode";
const OSSL_KDF_PARAM_DIGEST: &CStr = c"digest";
const OSSL_KDF_PARAM_KEY: &CStr = c"key";
const OSSL_KDF_PARAM_SALT: &CStr = c"salt";
const OSSL_KDF_PARAM_INFO: &CStr = c"info";

const EVP_KDF_HKDF_MODE_EXTRACT_ONLY: c_int = 1;
const EVP_KDF_HKDF_MODE_EXPAND_ONLY: c_int = 2;

/// A KDF algorithm, fetched from a library context.
///
/// `EVP_KDF_fetch` does not take a reference on the context, so [`Kdf::fetch`] only accepts one
/// that lives for the whole process.
pub struct Kdf {
    kdf: *mut EVP_KDF,
}

// An `EVP_KDF` is immutable; per-derivation state is a separate `EVP_KDF_CTX` per call.
unsafe impl Send for Kdf {}
unsafe impl Sync for Kdf {}

impl Kdf {
    /// Fetch `algorithm` from `ctx`, or from the default library context if `ctx` is `None`.
    pub fn fetch(ctx: Option<&'static LibCtxRef>, algorithm: &CStr) -> Result<Self, ErrorStack> {
        openssl_sys::init();
        let kdf = unsafe {
            cvt_p(EVP_KDF_fetch(
                ctx.map_or(ptr::null_mut(), ForeignTypeRef::as_ptr),
                algorithm.as_ptr(),
                ptr::null(),
            ))?
        };
        Ok(Self { kdf })
    }

    /// HKDF-Extract of `key` and `salt` with the hash named `digest`, into `out`, which must be
    /// the hash's output length.
    pub fn hkdf_extract(
        &self,
        digest: &CStr,
        key: &[u8],
        salt: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorStack> {
        let mut mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
        unsafe {
            self.derive(
                &[
                    OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE.as_ptr(), &mut mode),
                    utf8_param(OSSL_KDF_PARAM_DIGEST, digest),
                    octet_param(OSSL_KDF_PARAM_KEY, key),
                    octet_param(OSSL_KDF_PARAM_SALT, salt),
                    OSSL_PARAM_construct_end(),
                ],
                out,
            )
        }
    }

    /// HKDF-Expand of the pseudorandom key `key` and `info` with the hash named `digest`, filling
    /// `out`.
    pub fn hkdf_expand(
        &self,
        digest: &CStr,
        key: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorStack> {
        let mut mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
        unsafe {
            self.derive(
                &[
                    OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE.as_ptr(), &mut mode),
                    utf8_param(OSSL_KDF_PARAM_DIGEST, digest),
                    octet_param(OSSL_KDF_PARAM_KEY, key),
                    octet_param(OSSL_KDF_PARAM_INFO, info),
                    OSSL_PARAM_construct_end(),
                ],
                out,
            )
        }
    }

    /// `params` must be terminated, and its buffers must outlive the call.
    unsafe fn derive(&self, params: &[OSSL_PARAM], out: &mut [u8]) -> Result<(), ErrorStack> {
        unsafe {
            let ctx: *mut EVP_KDF_CTX = cvt_p(EVP_KDF_CTX_new(self.kdf))?;
            let result = cvt(EVP_KDF_derive(
                ctx,
                out.as_mut_ptr(),
                out.len(),
                params.as_ptr(),
            ));
            EVP_KDF_CTX_free(ctx);
            result.map(|_| ())
        }
    }
}

impl Drop for Kdf {
    fn drop(&mut self) {
        unsafe { EVP_KDF_free(self.kdf) };
    }
}

// OpenSSL only reads these buffers when setting parameters.
unsafe fn utf8_param(key: &CStr, value: &CStr) -> OSSL_PARAM {
    unsafe {
        OSSL_PARAM_construct_utf8_string(
            key.as_ptr(),
            value.as_ptr().cast_mut(),
            value.to_bytes().len(),
        )
    }
}

unsafe fn octet_param(key: &CStr, value: &[u8]) -> OSSL_PARAM {
    unsafe {
        OSSL_PARAM_construct_octet_string(
            key.as_ptr(),
            value.as_ptr().cast_mut().cast(),
            value.len(),
        )
    }
}
