//! MACs, via OpenSSL's `EVP_MAC` interface, for 3.0 and later.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use foreign_types::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::lib_ctx::LibCtxRef;
use openssl_sys::{
    EVP_MAC, EVP_MAC_CTX, EVP_MAC_CTX_free, EVP_MAC_CTX_get_mac_size, EVP_MAC_CTX_new,
    EVP_MAC_fetch, EVP_MAC_final, EVP_MAC_free, EVP_MAC_init, EVP_MAC_update, OSSL_PARAM,
    OSSL_PARAM_BLD_free, OSSL_PARAM_BLD_new, OSSL_PARAM_BLD_push_utf8_string,
    OSSL_PARAM_BLD_to_param, OSSL_PARAM_free,
};

use super::{cvt, cvt_p};

/// `OSSL_MAC_PARAM_DIGEST`.
const OSSL_MAC_PARAM_DIGEST: &[u8] = b"digest\0";

/// A MAC algorithm, fetched from a library context.
///
/// `EVP_MAC_fetch` does not take a reference on the context, so [`Mac::fetch`] only accepts one
/// that lives for the whole process.
pub struct Mac {
    mac: *mut EVP_MAC,
}

// An `EVP_MAC` is immutable; per-message state is a separate `EVP_MAC_CTX` per call.
unsafe impl Send for Mac {}
unsafe impl Sync for Mac {}

impl Mac {
    /// Fetch `algorithm` from `ctx`, or from the default library context if `ctx` is `None`.
    pub fn fetch(ctx: Option<&'static LibCtxRef>, algorithm: &str) -> Result<Self, ErrorStack> {
        openssl_sys::init();

        let name = CString::new(algorithm).map_err(|_| ErrorStack::get())?;
        let mac = unsafe {
            cvt_p(EVP_MAC_fetch(
                ctx.map_or(ptr::null_mut(), ForeignTypeRef::as_ptr),
                name.as_ptr(),
                ptr::null(),
            ))?
        };

        Ok(Self { mac })
    }

    /// MAC the concatenation of `data` under `key`, using the hash named `digest`.
    pub fn sign(&self, digest: &str, key: &[u8], data: &[&[u8]]) -> Result<Vec<u8>, ErrorStack> {
        let digest_c = CString::new(digest).map_err(|_| ErrorStack::get())?;
        let params = Params::digest(digest_c.as_c_str())?;

        let ctx = unsafe { cvt_p(EVP_MAC_CTX_new(self.mac))? };
        let result = self.sign_with(ctx, &params, key, data);
        unsafe { EVP_MAC_CTX_free(ctx) };
        result
    }

    fn sign_with(
        &self,
        ctx: *mut EVP_MAC_CTX,
        params: &Params,
        key: &[u8],
        data: &[&[u8]],
    ) -> Result<Vec<u8>, ErrorStack> {
        unsafe {
            // Never null: `EVP_MAC_init` treats a null key as "keep the current key", which
            // fails on a fresh context.
            cvt(EVP_MAC_init(ctx, key.as_ptr(), key.len(), params.as_ptr()))?;

            let mac_size = EVP_MAC_CTX_get_mac_size(ctx);
            if mac_size == 0 {
                return Err(ErrorStack::get());
            }
            let mut out = vec![0; mac_size as usize];
            for part in data {
                cvt(EVP_MAC_update(ctx, part.as_ptr(), part.len()))?;
            }

            let mut len = 0;
            cvt(EVP_MAC_final(ctx, out.as_mut_ptr(), &mut len, out.len()))?;
            out.truncate(len);
            Ok(out)
        }
    }
}

impl Drop for Mac {
    fn drop(&mut self) {
        unsafe { EVP_MAC_free(self.mac) };
    }
}

/// The `digest` parameter, as an `OSSL_PARAM` array.
struct Params(*mut OSSL_PARAM);

impl Params {
    fn digest(digest: &CStr) -> Result<Self, ErrorStack> {
        unsafe {
            let builder = cvt_p(OSSL_PARAM_BLD_new())?;
            let built = (|| {
                cvt(OSSL_PARAM_BLD_push_utf8_string(
                    builder,
                    OSSL_MAC_PARAM_DIGEST.as_ptr().cast::<c_char>(),
                    digest.as_ptr(),
                    digest.to_bytes().len(),
                ))?;
                cvt_p(OSSL_PARAM_BLD_to_param(builder))
            })();
            OSSL_PARAM_BLD_free(builder);

            Ok(Self(built?))
        }
    }

    fn as_ptr(&self) -> *const OSSL_PARAM {
        self.0
    }
}

impl Drop for Params {
    fn drop(&mut self) {
        unsafe { OSSL_PARAM_free(self.0) };
    }
}
