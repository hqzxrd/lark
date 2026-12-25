//! Strongly typed domain identifiers serialized transparently as strings.
//!
//! Prevents accidentally mixing profile, app-rule, and network-rule IDs in core logic
//! while keeping JSON and generated TypeScript representations as plain `string`.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! define_string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_string())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_string_id!(
    /// Identifier of a saved proxy [`super::Profile`].
    ProfileId
);

define_string_id!(
    /// Identifier of a per-application routing [`super::AppRule`].
    AppRuleId
);

define_string_id!(
    /// Identifier of a custom [`super::NetworkRule`].
    NetworkRuleId
);
