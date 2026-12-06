//! Key operations, run by the providers of the global library context.
//!
//! On OpenSSL 3.0 and later, an operation started without naming a library context fetches
//! its implementation from the default one, whatever context the key came from.

use openssl::error::ErrorStack;
use openssl::pkey::{PKeyRef, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use rustls::crypto::SharedSecret;
use zeroize::Zeroize;

#[cfg(ossl300)]
use foreign_types::{ForeignType, ForeignTypeRef};
#[cfg(ossl300)]
use openssl::md_ctx::MdCtx;
#[cfg(ossl300)]
use openssl_sys::{
    EVP_DigestSign, EVP_DigestVerify, EVP_MD_CTX, EVP_PKEY, EVP_PKEY_CTX, OSSL_LIB_CTX, OSSL_PARAM,
};
#[cfg(ossl300)]
use std::ffi::{c_char, c_int};
#[cfg(ossl300)]
use std::ptr;

#[cfg(ossl300)]
use super::{cvt, cvt_p};

#[cfg(ossl300)]
unsafe extern "C" {
    fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut OSSL_LIB_CTX,
        pkey: *mut EVP_PKEY,
        propquery: *const c_char,
    ) -> *mut EVP_PKEY_CTX;
    fn EVP_DigestSignInit_ex(
        ctx: *mut EVP_MD_CTX,
        pctx: *mut *mut EVP_PKEY_CTX,
        mdname: *const c_char,
        libctx: *mut OSSL_LIB_CTX,
        props: *const c_char,
        pkey: *mut EVP_PKEY,
        params: *const OSSL_PARAM,
    ) -> c_int;
    fn EVP_DigestVerifyInit_ex(
        ctx: *mut EVP_MD_CTX,
        pctx: *mut *mut EVP_PKEY_CTX,
        mdname: *const c_char,
        libctx: *mut OSSL_LIB_CTX,
        props: *const c_char,
        pkey: *mut EVP_PKEY,
        params: *const OSSL_PARAM,
    ) -> c_int;
}

#[cfg(ossl300)]
fn global_lib_ctx_ptr() -> *mut OSSL_LIB_CTX {
    crate::get_global_lib_ctx().map_or(ptr::null_mut(), ForeignTypeRef::as_ptr)
}

/// A context for operations with `key`.
#[cfg(ossl300)]
pub(crate) fn pkey_ctx<T>(key: &PKeyRef<T>) -> Result<PkeyCtx<T>, ErrorStack> {
    unsafe {
        let ctx = cvt_p(EVP_PKEY_CTX_new_from_pkey(
            global_lib_ctx_ptr(),
            key.as_ptr(),
            ptr::null(),
        ))?;
        Ok(PkeyCtx::from_ptr(ctx))
    }
}

#[cfg(not(ossl300))]
pub(crate) fn pkey_ctx<T>(key: &PKeyRef<T>) -> Result<PkeyCtx<T>, ErrorStack> {
    PkeyCtx::new(key)
}

/// A context for one-shot signing with `key`, which must not take a digest.
#[cfg(ossl300)]
pub(crate) fn sign_ctx(key: &PKeyRef<Private>) -> Result<MdCtx, ErrorStack> {
    let ctx = MdCtx::new()?;
    unsafe {
        cvt(EVP_DigestSignInit_ex(
            ctx.as_ptr(),
            ptr::null_mut(),
            ptr::null(),
            global_lib_ctx_ptr(),
            ptr::null(),
            key.as_ptr(),
            ptr::null(),
        ))?;
    }
    Ok(ctx)
}

/// A context for one-shot verification with `key`, which must not take a digest.
#[cfg(ossl300)]
pub(crate) fn verify_ctx(key: &PKeyRef<Public>) -> Result<MdCtx, ErrorStack> {
    let ctx = MdCtx::new()?;
    unsafe {
        cvt(EVP_DigestVerifyInit_ex(
            ctx.as_ptr(),
            ptr::null_mut(),
            ptr::null(),
            global_lib_ctx_ptr(),
            ptr::null(),
            key.as_ptr(),
            ptr::null(),
        ))?;
    }
    Ok(ctx)
}

/// Sign `message` with `key`, which must not take a digest (Ed25519 or Ed448).
#[cfg(ossl300)]
pub(crate) fn sign_oneshot(key: &PKeyRef<Private>, message: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let ctx = sign_ctx(key)?;
    unsafe {
        let mut len = 0;
        cvt(EVP_DigestSign(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut len,
            message.as_ptr(),
            message.len(),
        ))?;
        let mut signature = vec![0; len];
        cvt(EVP_DigestSign(
            ctx.as_ptr(),
            signature.as_mut_ptr(),
            &mut len,
            message.as_ptr(),
            message.len(),
        ))?;
        signature.truncate(len);
        Ok(signature)
    }
}

#[cfg(not(ossl300))]
pub(crate) fn sign_oneshot(key: &PKeyRef<Private>, message: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    openssl::sign::Signer::new_without_digest(key)?.sign_oneshot_to_vec(message)
}

/// Verify `signature` over `message` with `key`, which must not take a digest (Ed25519 or
/// Ed448).
#[cfg(ossl300)]
pub(crate) fn verify_oneshot(
    key: &PKeyRef<Public>,
    signature: &[u8],
    message: &[u8],
) -> Result<bool, ErrorStack> {
    let ctx = verify_ctx(key)?;
    let r = unsafe {
        EVP_DigestVerify(
            ctx.as_ptr(),
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
        )
    };
    match r {
        1 => Ok(true),
        0 => {
            // Clear the error queue left by a signature that does not verify.
            ErrorStack::get();
            Ok(false)
        }
        _ => Err(ErrorStack::get()),
    }
}

#[cfg(not(ossl300))]
pub(crate) fn verify_oneshot(
    key: &PKeyRef<Public>,
    signature: &[u8],
    message: &[u8],
) -> Result<bool, ErrorStack> {
    openssl::sign::Verifier::new_without_digest(key)?.verify_oneshot(signature, message)
}

/// Key agreement between `key` and `peer`.
pub(crate) fn derive_shared_secret(
    key: &PKeyRef<Private>,
    peer: &PKeyRef<Public>,
) -> Result<SharedSecret, ErrorStack> {
    let mut ctx = pkey_ctx(key)?;
    ctx.derive_init()?;
    ctx.derive_set_peer(peer)?;
    let mut secret = Vec::new();
    ctx.derive_to_vec(&mut secret)?;
    let shared = SharedSecret::from(secret.as_slice());
    secret.zeroize();
    Ok(shared)
}
