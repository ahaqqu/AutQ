//! AutQ — the central identity provider (OIDC) for the ahaqqu.com fleet.
//!
//! Design authority: `docs/ENTERPRISE_ARCHITECTURE.md`. This crate is kept
//! as a library so the integration tests drive the real router in-process
//! (`tower::ServiceExt::oneshot`) — the seam the architecture doc requires.

pub mod audit;
pub mod config;
pub mod error;
pub mod logging;
pub mod routes;
pub mod state;
