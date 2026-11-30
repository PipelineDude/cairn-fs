//! P2 #32: `zeroize_keys()` must clear the pending (not-yet-persisted)
//! wrapped-KEK envelope too, not just the KEK/passphrase/priv-key slots.

#[test]
fn zeroize_keys_clears_pending_wrapped_kek() {
    let ctx = cairn_seal::CryptoCtx::new_symmetric(
        3,
        10,
        "zstd".to_string(),
        "chacha20".to_string(),
        None,
        false,
        1024,
        secrecy::SecretString::from("p2-32-pass-1234"),
        None, // no existing KEK: the ctx mints one, envelope is pending
    )
    .unwrap();
    // Precondition: a fresh symmetric ctx carries a pending envelope.
    let pending = ctx.wrapped_kek();
    assert!(pending.is_some(), "fresh symmetric ctx must carry a pending KEK");
    assert!(!pending.unwrap().is_empty());

    ctx.zeroize_keys();

    // The pending envelope must be gone (zeroized) like every other secret.
    assert!(ctx.wrapped_kek().is_none(), "pending_wrapped_kek survived zeroize_keys");
}
