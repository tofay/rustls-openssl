//! # FIPS support
//!
//! To use rustls with OpenSSL in FIPS mode, perform the following actions.
//!
//! ## 1. Specify `require_ems` when constructing [rustls::ClientConfig] or [rustls::ServerConfig]
//!
//! See [rustls documentation](https://docs.rs/rustls/latest/rustls/client/struct.ClientConfig.html#structfield.require_ems) for rationale.
//!
//! ## 2. Enable FIPS mode for OpenSSL
//!
//! FIPS mode can be enabled with [enable()]. On OpenSSL 3.0 and later that is optional if the
//! library context this crate uses is already in FIPS mode; on OpenSSL 1.1.1 it is the only way
//! to turn it on in-process.
//!
//! ## 3. Validate the FIPS status of your ClientConfig or ServerConfig at runtime
//! See [rustls documenation on FIPS](https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html#3-validate-the-fips-status-of-your-clientconfigserverconfig-at-run-time).

/// Returns `true` if OpenSSL is running in FIPS mode.
#[cfg(fips_module)]
pub(crate) fn enabled() -> bool {
    openssl::fips::enabled()
}

#[cfg(not(fips_module))]
pub(crate) fn enabled() -> bool {
    crate::openssl_internal::fips_enabled(crate::get_global_lib_ctx())
}

/// Whether [`enable`] has succeeded.
#[cfg(not(fips_module))]
static FIPS_ENABLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();

#[cfg(not(fips_module))]
pub(crate) fn fips_already_enabled() -> bool {
    FIPS_ENABLED.get().is_some()
}

/// Enable FIPS mode for OpenSSL.
///
/// This should be called on application startup before the provider is used.
///
/// On OpenSSL 1.1.1 this calls [FIPS_mode_set](https://wiki.openssl.org/index.php/FIPS_mode_set()).
/// On OpenSSL 3 this loads a FIPS provider, which must be available.
///
/// Panics if FIPS cannot be enabled.
#[cfg(fips_module)]
pub fn enable() {
    openssl::fips::enable(true).expect("Failed to enable FIPS mode.");
}

/// Enable FIPS mode for OpenSSL.
///
/// This function is a convenience helper to programmatically enforce FIPS mode
/// on OpenSSL 3.x. Calling this is optional if the library context this crate uses is
/// already in FIPS mode.
///
/// On OpenSSL 3.x, this loads the `fips`, and `base` providers, and sets default
/// properties to strictly require `fips=yes`.
/// On OpenSSL 1.1.1 this calls [FIPS_mode_set](https://wiki.openssl.org/index.php/FIPS_mode_set()).
///
/// FIPS mode is enabled in the library context set with [`crate::set_global_lib_ctx`], so call
/// that first.
///
/// Panics if FIPS cannot be enabled, or if this crate has already fetched an algorithm and an
/// earlier call has not enabled FIPS.
#[cfg(not(fips_module))]
pub fn enable() {
    if fips_already_enabled() {
        return;
    }

    let _guard = crate::lib_ctx::acquire_lib_ctx_lock().expect(
        "fips::enable() called after a process-wide cache has already captured the \
         global library context; call fips::enable() before any other function in this crate",
    );

    use once_cell::sync::OnceCell;
    use openssl::provider::Provider;

    use crate::openssl_internal;

    /// Kept for the life of the process: dropping a `Provider` unloads it.
    static LOADED: OnceCell<(Provider, Provider)> = OnceCell::new();

    LOADED.get_or_init(|| {
        let ctx = crate::get_global_lib_ctx();
        let fips = Provider::load(ctx, "fips").expect("Failed to load FIPS provider.");
        let base = Provider::load(ctx, "base").expect("Failed to load Base provider.");
        openssl_internal::set_default_properties(ctx, "fips=yes")
            .expect("Failed to set 'fips=yes'.");

        (fips, base)
    });
    let _ = FIPS_ENABLED.set(());
}

#[cfg(all(test, ossl300, feature = "ossl-context"))]
mod tests {
    const CHILD_STARTED: &str = "fips-status-child-started";
    const CHILD_REPORTED_FIPS: &str = "fips-status-child-sees-FIPS-enabled";

    /// `fips::enabled()` reads the global context, not the default one.
    ///
    /// Runs in a subprocess, because default properties cannot be unset.
    #[test]
    fn fips_status_follows_the_global_context() {
        assert!(
            crate::get_global_lib_ctx().is_some(),
            "the `ossl-context` feature is on but no global context was set"
        );

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fips::tests::fips_status_of_the_global_context",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .expect("failed to run child process");

        let out = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        assert!(out.contains(CHILD_STARTED), "child never started.\n{out}");
        assert!(
            out.contains(CHILD_REPORTED_FIPS),
            "`fips::enabled()` reported FIPS off for a global context with `fips=yes`.\n{out}"
        );
    }

    #[test]
    #[ignore = "run by fips_status_follows_the_global_context"]
    fn fips_status_of_the_global_context() {
        println!("{CHILD_STARTED}");

        // Under `--features fips`, the test constructor has already set `fips=yes`.
        if super::enabled() {
            println!("{CHILD_REPORTED_FIPS}");
            return;
        }
        crate::openssl_internal::set_default_properties(crate::get_global_lib_ctx(), "fips=yes")
            .expect("failed to set 'fips=yes'");
        if super::enabled() {
            println!("{CHILD_REPORTED_FIPS}");
        }
    }
}

#[cfg(all(test, feature = "fips", not(fips_module)))]
mod enable_tests {
    #[test]
    fn enable_again_after_a_cache_was_primed() {
        let _ = crate::hash::Algorithm::SHA256.mdref();
        super::enable();
        assert!(super::enabled());
    }
}
