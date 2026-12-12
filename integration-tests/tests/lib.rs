#![expect(
    clippy::disallowed_methods,
    reason = "test crate may read the environment (see clippy.toml)."
)]

mod cases;
