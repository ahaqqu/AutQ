//! Database access modules (§4.2: all DB access organized here so a future
//! store swap is a reimplementation of these modules, not the protocol core).

pub mod clients;
pub mod codes;
pub mod deletions;
pub mod grants;
pub mod oidc_keys;
pub mod sessions;
pub mod users;
