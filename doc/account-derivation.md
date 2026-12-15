# Account Derivation

This document describes how Sig.Network identifies blockchains and derives user accounts using industry standards.

## Chain Identification

### How do we identify blockchains?
Chain identification is not a well-defined subject. In the Ethereum world, [EIP155](https://eips.ethereum.org/EIPS/eip-155) is widely used, but when we want to include networks like Bitcoin, Solana, etc., we need another standard that supports a wider range of chains.

At Sig.Network we use the [CAIP-2](https://chainagnostic.org/CAIPs/caip-2) standard. It allows us to distinguish chains across different ecosystems and architectures.

### Supported Source Chains

| Chain | CAIP-2 chain ID |
|---|---|
| Ethereum | `eip155:1` |
| Solana | `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` |
| Canton | `canton:global` |
| Midnight | `midnight:mainnet` |
| Tron | `tron:728126428` |

The chain ID in a derivation path is the request's source chain, where the sender is; the chain a signature is used on plays no part. `canton` and `midnight` are not registered CAIP-2 namespaces; their IDs are this project's own.

For simplicity, we reuse Mainnet derivation paths for all dev and testnet networks. For example, Ethereum Sepolia will have the same derivation path as Ethereum Mainnet.

## Account Derivation

### How do we derive user accounts?
We are using an extended version of the [CAIP-10](https://chainagnostic.org/CAIPs/caip-10) standard.

### Derivation Path Structure

A key's derivation path names the [key version](glossary.md#key-version) and the key's [purpose](glossary.md#purpose-of-the-key), which is what the key signs.

| `PURPOSE` | Signs | Derivation path |
|---|---|---|
| `plain` | [plain sign requests](glossary.md#plain-sign-request) | `{SIGNET_DERIVATION_PREFIX}:{KEY_VERSION}:{PURPOSE}:{CAIP2_CHAIN_ID}:{SENDER}:{DERIVATION_PATH}` |
| `bidirectional` | [bidirectional requests](glossary.md#bidirectional-request) | `{SIGNET_DERIVATION_PREFIX}:{KEY_VERSION}:{PURPOSE}:{CAIP2_CHAIN_ID}:{SENDER}:{DERIVATION_PATH}` |
| `attestation` | [attestations](glossary.md#attestation) of bidirectional requests | `{SIGNET_DERIVATION_PREFIX}:{KEY_VERSION}:{PURPOSE}:{CAIP2_CHAIN_ID}:{SENDER}` |
| `system` | transactions of a [system account](glossary.md#system-account) | `{SIGNET_DERIVATION_PREFIX}:{KEY_VERSION}:{PURPOSE}:{CAIP2_CHAIN_ID}:{DERIVATION_PATH}` |

Where:
- **SIGNET_DERIVATION_PREFIX** = `sig.network derivation`
- **KEY_VERSION** - The key version, in decimal: `2`
- **PURPOSE** - The key's purpose, from the table above
- **CAIP2_CHAIN_ID** - CAIP-2 chain_id, for example `eip155:1`
- **SENDER** - Account ID, often a public key, of the account that sent the signature request
- **DERIVATION_PATH** - A string provided by the SENDER, or by the MPC network for a system account, that is included at the end of the derivation path

Two purposes never derive the same key, whatever the sender and path: neither the prefix, the key version nor a purpose contains `:`, so every derivation path names its purpose in the same field.

The attestation key has no `DERIVATION_PATH`: a contract has one per key version, used for all its attestations.

Key versions 0 and 1, which the MPC no longer serves, derived from the same MPC root key as key version 2, so a compromise of that root key also exposes key version 2. Every key version after 2 has a root key of its own, so the same sender and path derive a different key at each key version; an application keeps the key version its users' accounts are under.

### From Path to Key

`derive_epsilon` hashes the derivation path with Keccak-256 to a scalar, `epsilon`. The key is `epsilon * G + root public key` (`derive_key`).

### Contract-Based Derivation

In case the sender is a contract, `DERIVATION_PATH` can identify a specific user. Contract developers are free to choose their own scheme for user identification or follow one of the existing standards.
