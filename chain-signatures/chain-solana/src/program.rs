//! Bindings to the Signet program; see "Program bindings" in the crate README.
#![allow(unexpected_cfgs, clippy::too_many_arguments)] // declare_program! bindings mirror the on-chain program; cfg/argument shapes are generated.

use anchor_lang::prelude::*;

declare_program!(solana_signet_program);
