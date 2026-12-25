//! Pure profile import, URI/config parsing, and lossless YAML serialization for Lark profiles.
//! Supports common proxy URI schemes, WireGuard/Amnezia configs, and mihomo YAML mappings.

mod amnezia_vpn;
mod hysteria2;
mod import;
mod shadowsocks;
mod socks;
mod trojan;
mod tuic;
mod uri_authority;
mod uri_query;
mod vless;
mod wireguard;
mod wireguard_config;
mod yaml_codec;
mod yaml_short_id;

pub use self::import::parse_import_input;
pub(crate) use self::yaml_codec::profile_to_yaml_mapping;
pub use self::yaml_codec::{profile_to_yaml_snippet, update_profile_from_yaml};
pub use self::yaml_short_id::ensure_quoted_short_id_lines;
