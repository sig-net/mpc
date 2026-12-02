use secrecy::SecretString;
use std::fmt;
use url::Url;

/// Canton OIDC client-credentials authentication configuration.
#[derive(Clone)]
pub struct CantonAuthConfig {
    pub token_url: Url,
    pub client_id: String,
    /// Carried as a [`SecretString`]: the secret is only exposed when the OIDC
    /// client is built, so deriving `Debug` cannot leak it.
    pub client_secret: SecretString,
    pub audience: String,
    pub scope: Option<String>,
}

impl CantonAuthConfig {
    pub fn kind(&self) -> &'static str {
        "oidc-client-credentials"
    }
}

/// Canton JSON Ledger API configuration.
#[derive(Clone)]
pub struct CantonConfig {
    pub json_api_url: Url,
    pub json_api_ws_url: Url,
    pub auth: CantonAuthConfig,
    pub ledger_api_user: String,
    pub party_id: String,
    /// The Signer contract ID on the Canton ledger. Changes on every DAR
    /// redeployment — requires MPC node restart with the new value.
    pub signer_contract_id: String,
    /// Template ID of the Signer contract, in package-name form
    /// (`#signet-signer-v1:Signer:Signer`) — stable across DAR upgrades.
    pub signer_template_id: String,
}

// Compile-time guards (secret-management rules 2 and 5).
static_assertions::assert_not_impl_any!(CantonAuthConfig: std::fmt::Display, serde::Serialize);
static_assertions::assert_not_impl_any!(CantonConfig: std::fmt::Display, serde::Serialize);

impl fmt::Debug for CantonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CantonConfig")
            .field("json_api_url", &self.json_api_url)
            .field("json_api_ws_url", &self.json_api_ws_url)
            .field("auth", &self.auth.kind())
            .field("ledger_api_user", &self.ledger_api_user)
            .field("party_id", &self.party_id)
            .field("signer_contract_id", &self.signer_contract_id)
            .field("signer_template_id", &self.signer_template_id)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Debug` renders only the auth kind, so neither the raw client secret nor
    /// an encoding of it can appear.
    #[test]
    fn debug_redacts_the_oidc_client_secret() {
        let secret = "oidc-secret-sentinel";
        let config = CantonConfig {
            json_api_url: Url::parse("https://ledger.example.org").unwrap(),
            json_api_ws_url: Url::parse("wss://ledger.example.org").unwrap(),
            auth: CantonAuthConfig {
                token_url: Url::parse("https://auth.example.org/token").unwrap(),
                client_id: "client".to_owned(),
                client_secret: secret.into(),
                audience: "audience".to_owned(),
                scope: None,
            },
            ledger_api_user: "user".to_owned(),
            party_id: "party".to_owned(),
            signer_contract_id: "contract".to_owned(),
            signer_template_id: "template".to_owned(),
        };

        let rendered = format!("{config:?}");
        assert!(
            rendered.contains("oidc-client-credentials"),
            "expected oidc-client-credentials in Debug output"
        );
        assert!(
            !rendered.contains(secret),
            "oidc client secret leaked in Debug output"
        );
        assert!(
            !rendered.contains(&hex::encode(secret.as_bytes())),
            "oidc client secret leaked as hex"
        );
        assert!(
            !rendered.contains("b2lkYy1zZWNyZXQtc2VudGluZWw="),
            "oidc client secret leaked as base64"
        );
    }
}
