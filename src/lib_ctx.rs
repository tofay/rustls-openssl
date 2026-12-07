//! The global OpenSSL library context (OpenSSL 3.0 and later).
//!
//! Set the context, then enable FIPS if required, before calling anything else in this crate:
//!
//! - Digests, ciphers, HMAC, HKDF and Ed25519 availability are fetched once and cached for the
//!   life of the process, so [`set_global_lib_ctx`] fails once any of them has been fetched.
//! - [`crate::fips::enable`] loads the FIPS provider into the current context, so
//!   [`set_global_lib_ctx`] fails after it.

use std::fmt;
use std::sync::{Mutex, OnceLock};

pub use openssl::lib_ctx::{LibCtx, LibCtxRef};

static GLOBAL_LIB_CTX: OnceLock<LibCtx> = OnceLock::new();

/// Whether a process-wide cache has already captured the global library context.
static LIB_CTX_PRIMED: OnceLock<()> = OnceLock::new();

/// Serialises `set_global_lib_ctx` and `fips::enable` against `primed_lib_ctx`, so no cache
/// can prime the context between their check and their update.
static LIB_CTX_LOCK: Mutex<()> = Mutex::new(());

/// Acquires the library context lock and checks whether it has been primed.
///
/// Returns `Some(guard)` if the context has not been primed, or `None` if it has.
/// The lock is held until the returned guard is dropped.
pub(crate) fn acquire_lib_ctx_lock() -> Option<std::sync::MutexGuard<'static, ()>> {
    let guard = LIB_CTX_LOCK.lock().unwrap();
    if LIB_CTX_PRIMED.get().is_some() {
        None
    } else {
        Some(guard)
    }
}

/// Sets the global OpenSSL library context for this crate.
///
/// Call this before anything else in this crate; see the module documentation.
///
/// `openssl.cnf` and `OPENSSL_FORCE_FIPS_MODE` only configure the default context, so with a
/// context set, use [`crate::fips::enable`] to enable FIPS mode.
pub fn set_global_lib_ctx(ctx: LibCtx) -> Result<(), LibCtxError> {
    let _guard = acquire_lib_ctx_lock().ok_or(LibCtxError::AlreadyUsed)?;
    if crate::fips::fips_already_enabled() {
        return Err(LibCtxError::FipsAlreadyEnabled);
    }
    GLOBAL_LIB_CTX.set(ctx).map_err(|_| LibCtxError::AlreadySet)
}

/// The global library context, recording that a process-wide cache has taken it.
///
/// Use this when caching a fetched algorithm; otherwise use [`get_global_lib_ctx`].
pub(crate) fn primed_lib_ctx() -> Option<&'static LibCtxRef> {
    let _guard = LIB_CTX_LOCK.lock().unwrap();
    let _ = LIB_CTX_PRIMED.set(());
    GLOBAL_LIB_CTX.get().map(|ctx| ctx.as_ref())
}

/// The global library context, or `None` if unset. Unlike [`primed_lib_ctx`], this does not
/// stop [`set_global_lib_ctx`] being called afterwards.
#[doc(hidden)]
pub fn get_global_lib_ctx() -> Option<&'static LibCtxRef> {
    GLOBAL_LIB_CTX.get().map(|ctx| ctx.as_ref())
}

/// Why [`set_global_lib_ctx`] refused to set the global library context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibCtxError {
    /// A library context has already been set.
    AlreadySet,

    /// A process-wide cache has already fetched an algorithm from the current context. Call
    /// [`set_global_lib_ctx`] before anything else in this crate.
    AlreadyUsed,

    /// FIPS mode has already been enabled. Call [`set_global_lib_ctx`] before
    /// [`crate::fips::enable`].
    FipsAlreadyEnabled,
}

impl fmt::Display for LibCtxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadySet => write!(f, "the global library context has already been set"),
            Self::AlreadyUsed => write!(
                f,
                "the library context has already been used by a process-wide cache; \
                 set_global_lib_ctx() must be called before any other function in this crate"
            ),
            Self::FipsAlreadyEnabled => write!(
                f,
                "FIPS mode has already been enabled; \
                 set_global_lib_ctx() must be called before fips::enable()"
            ),
        }
    }
}

impl std::error::Error for LibCtxError {}

// Without the test constructor, which sets the context and enables FIPS mode.
#[cfg(all(test, not(any(feature = "ossl-context", feature = "fips"))))]
mod tests {
    use super::*;

    const CHILD_STARTED: &str = "set-lib-ctx-child-started";
    const CHILD_SET_AFTER_READ: &str = "set-lib-ctx-after-a-plain-read-succeeded";
    const CHILD_SET_AFTER_PRIME_REFUSED: &str = "set-lib-ctx-after-a-cache-was-primed-refused";
    const CHILD_OPERATIONS_IN_GLOBAL: &str = "key-operations-ran-in-the-global-context";

    /// Runs the ignored test `child` in a subprocess, since setting the context cannot be
    /// undone, and asserts that it printed `marker`.
    fn run_child(child: &str, marker: &str) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", child, "--ignored", "--nocapture"])
            .output()
            .expect("failed to run child process");

        let out = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(out.contains(CHILD_STARTED), "child never started.\n{out}");
        assert!(
            out.contains(marker),
            "child did not report {marker}.\n{out}"
        );
    }

    #[test]
    fn set_global_lib_ctx_succeeds_after_a_plain_read() {
        run_child(
            "lib_ctx::tests::set_the_context_after_a_plain_read",
            CHILD_SET_AFTER_READ,
        );
    }

    #[test]
    fn set_global_lib_ctx_is_refused_after_a_cache_was_primed() {
        run_child(
            "lib_ctx::tests::set_the_context_after_a_cache_was_primed",
            CHILD_SET_AFTER_PRIME_REFUSED,
        );
    }

    #[test]
    fn key_operations_use_the_global_context() {
        run_child(
            "lib_ctx::tests::run_key_operations_with_both_contexts_usable",
            CHILD_OPERATIONS_IN_GLOBAL,
        );
    }

    #[test]
    #[ignore = "run by key_operations_use_the_global_context"]
    fn run_key_operations_with_both_contexts_usable() {
        use crate::openssl_internal::PkeyCtxExt as _;
        use crate::openssl_internal::pkey_ops::{pkey_ctx, sign_ctx, verify_ctx};
        use foreign_types::ForeignType as _;
        use openssl::pkey::{KeyType, PKey};
        use openssl::pkey_ctx::PkeyCtx;
        use openssl::provider::Provider;
        use openssl_sys::{EVP_MD_CTX, EVP_PKEY_CTX, OSSL_PROVIDER};

        unsafe extern "C" {
            fn EVP_PKEY_CTX_get0_provider(ctx: *const EVP_PKEY_CTX) -> *const OSSL_PROVIDER;
            fn EVP_MD_CTX_get_pkey_ctx(ctx: *const EVP_MD_CTX) -> *mut EVP_PKEY_CTX;
        }
        let provider_of = |ctx: *const EVP_PKEY_CTX| unsafe { EVP_PKEY_CTX_get0_provider(ctx) };

        println!("{CHILD_STARTED}");

        let ctx = LibCtx::new().expect("failed to create a library context");
        let provider = Provider::load(Some(&ctx), "default").expect("failed to load a provider");
        let global_provider = provider.as_ptr().cast_const();
        set_global_lib_ctx(ctx).expect("failed to set the global context");
        let ctx = get_global_lib_ctx();

        let keygen = |name: &'static [u8]| {
            let mut kctx = PkeyCtx::<()>::new_from_name(ctx, name).unwrap();
            kctx.keygen_init().unwrap();
            kctx.keygen().unwrap()
        };

        let x25519 = keygen(b"X25519\0");
        let mut derive = pkey_ctx(&x25519).unwrap();
        derive.derive_init().unwrap();
        assert_eq!(provider_of(derive.as_ptr()), global_provider);

        #[allow(clippy::disallowed_methods)]
        let mut unbound = PkeyCtx::new(&x25519).unwrap();
        unbound.derive_init().unwrap();
        assert_ne!(
            provider_of(unbound.as_ptr()),
            global_provider,
            "an operation without a context should run in the default one"
        );

        let ed25519 = keygen(b"ED25519\0");
        let sign = sign_ctx(&ed25519).unwrap();
        assert_eq!(
            provider_of(unsafe { EVP_MD_CTX_get_pkey_ctx(sign.as_ptr()) }),
            global_provider
        );

        let public = PKey::public_key_from_raw_bytes_ex(
            ctx,
            KeyType::ED25519,
            None,
            &ed25519.raw_public_key().unwrap(),
        )
        .unwrap();
        let verify = verify_ctx(&public).unwrap();
        assert_eq!(
            provider_of(unsafe { EVP_MD_CTX_get_pkey_ctx(verify.as_ptr()) }),
            global_provider
        );

        println!("{CHILD_OPERATIONS_IN_GLOBAL}");
    }

    #[test]
    #[ignore = "run by set_global_lib_ctx_succeeds_after_a_plain_read"]
    fn set_the_context_after_a_plain_read() {
        println!("{CHILD_STARTED}");

        assert!(get_global_lib_ctx().is_none());
        let ctx = LibCtx::new().expect("failed to create a library context");
        assert_eq!(set_global_lib_ctx(ctx), Ok(()));
        println!("{CHILD_SET_AFTER_READ}");
    }

    #[test]
    #[ignore = "run by set_global_lib_ctx_is_refused_after_a_cache_was_primed"]
    fn set_the_context_after_a_cache_was_primed() {
        println!("{CHILD_STARTED}");

        let _ = crate::hash::Algorithm::SHA256.mdref();

        let ctx = LibCtx::new().expect("failed to create a library context");
        assert_eq!(set_global_lib_ctx(ctx), Err(LibCtxError::AlreadyUsed));
        println!("{CHILD_SET_AFTER_PRIME_REFUSED}");
    }
}
