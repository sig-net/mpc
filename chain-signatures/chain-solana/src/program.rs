//! Bindings to the Signet program; see "Program bindings" in the crate README.
#![expect(
    unexpected_cfgs,
    clippy::too_many_arguments,
    reason = "declare_program! bindings mirror the on-chain program; cfg/argument shapes are generated."
)]

use anchor_lang::prelude::*;

declare_program!(solana_signet_program);
