//! Structured JSON logging via `tracing` (§4.9 item 9).
//!
//! Every observable event goes through this subscriber as structured JSON —
//! there is no ad-hoc stdout logging anywhere else in the codebase.

/// Install the global JSON subscriber. `RUST_LOG` overrides the default level
/// (`info` for staging/production, `debug` for dev).
pub fn init(environment: &str) {
    let default_filter = if environment == "dev" {
        "debug"
    } else {
        "info"
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));

    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(filter)
        .with_target(false)
        .init();
}
