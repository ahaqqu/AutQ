//! AutQ — the central identity provider (OIDC) for the ahaqqu.com fleet.
//!
//! Design authority: `docs/ENTERPRISE_ARCHITECTURE.md`. This crate is kept
//! as a library so the integration tests drive the real router in-process
//! (`tower::ServiceExt::oneshot`) — the seam the architecture doc requires.

pub mod audit;
pub mod config;
pub mod envfile;
pub mod error;
pub mod google;
pub mod i18n;
pub mod logging;
pub mod oidc;
pub mod ratelimit;
pub mod routes;
pub mod secrets;
pub mod secure_headers;
pub mod session_keys;
pub mod state;
pub mod store;
pub mod util;
