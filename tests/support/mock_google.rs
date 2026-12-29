//! Mock Google upstream IdP (the only mocked boundary in the test suite, §3):
//! discovery + JWKS + /authorize + /token, minting real ES256 ID tokens that
//! `openidconnect` validates end-to-end. Synthetic fixtures only (§4.9 item 7).

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePrivateKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const MOCK_CODE: &str = "mock-auth-code-0001";

/// One upstream identity the mock can "authenticate" as.
#[derive(Clone)]
pub struct MockIdentity {
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
}

impl MockIdentity {
    fn new(subject: &str, email: &str, email_verified: bool, name: &str) -> Self {
        Self {
            subject: subject.to_owned(),
            email: email.to_owned(),
            email_verified,
            name: Some(name.to_owned()),
        }
    }
}

/// Identity A: the standard fixture every non-switching mock speaks as.
fn identity_a(email_verified: bool) -> MockIdentity {
    MockIdentity::new(
        "mock-google-subject-2468",
        "parent@example.com",
        email_verified,
        "Test Parent",
    )
}

/// Identity B: the second account for switching tests.
fn identity_b() -> MockIdentity {
    MockIdentity::new(
        "mock-google-subject-1357",
        "child@example.com",
        true,
        "Test Child",
    )
}

pub struct MockGoogle {
    pub base_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    /// Second identity, served on alternating /authorize hits by
    /// [`MockGoogle::start_switching`] (account-switch fixtures).
    pub subject_alt: String,
    pub email_alt: String,
    shutdown: tokio::sync::oneshot::Sender<()>,
}

/// Per-flow capture at /authorize, keyed by code (single-flow per mock in
/// practice): the nonce is echoed into the ID token, the identity decides
/// who the mock "was" at the token endpoint.
#[derive(Clone)]
struct FlowCapture {
    nonce: String,
    identity: MockIdentity,
}

struct MockState {
    base_url: String,
    client_id: String,
    client_secret: String,
    signing_key: EncodingKey,
    verifying_point: p256::ecdsa::VerifyingKey,
    flows: Mutex<std::collections::HashMap<String, FlowCapture>>,
    /// Identity per /authorize hit (alternating when the two differ).
    identities: [MockIdentity; 2],
    hits: AtomicUsize,
}

impl MockGoogle {
    /// Standard mock: a verified Google account.
    pub async fn start() -> Self {
        Self::start_with_email_verified(true).await
    }

    /// T14 fixture: Google returns `email_verified=false` — AutQ must refuse.
    pub async fn start_unverified() -> Self {
        Self::start_with_email_verified(false).await
    }

    /// Account-switch fixture: verified identities A and B, served
    /// alternately per /authorize hit — the second Google round-trip from
    /// one browser comes back as a different person.
    pub async fn start_switching() -> Self {
        Self::spawn(identity_a(true), identity_b()).await
    }

    async fn start_with_email_verified(email_verified: bool) -> Self {
        let identity = identity_a(email_verified);
        Self::spawn(identity.clone(), identity).await
    }

    async fn spawn(a: MockIdentity, b: MockIdentity) -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let signing = SigningKey::from_slice(&seed).unwrap();
        let encoding = EncodingKey::from_ec_pem(
            signing
                .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();

        // Bind first so the issuer URL is known before any request arrives.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let state = Arc::new(MockState {
            base_url: base_url.clone(),
            client_id: "mock-google-client-id".to_owned(),
            client_secret: "mock-google-client-secret".to_owned(),
            signing_key: encoding,
            verifying_point: *signing.verifying_key(),
            flows: Mutex::new(std::collections::HashMap::new()),
            identities: [a.clone(), b.clone()],
            hits: AtomicUsize::new(0),
        });

        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks.json", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post_token())
            .with_state(state);

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });

        Self {
            client_id: "mock-google-client-id".to_owned(),
            client_secret: "mock-google-client-secret".to_owned(),
            subject: a.subject,
            email: a.email,
            email_verified: a.email_verified,
            name: a.name,
            subject_alt: b.subject,
            email_alt: b.email,
            base_url,
            shutdown: shutdown_tx,
        }
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown.send(());
    }
}

fn post_token() -> axum::routing::MethodRouter<Arc<MockState>> {
    axum::routing::post(token)
}

async fn discovery(State(state): State<Arc<MockState>>) -> Json<serde_json::Value> {
    Json(json!({
        "issuer": state.base_url,
        "authorization_endpoint": format!("{}/authorize", state.base_url),
        "token_endpoint": format!("{}/token", state.base_url),
        "jwks_uri": format!("{}/jwks.json", state.base_url),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "email", "profile"],
        "claims_supported": ["sub", "email", "email_verified", "name", "picture", "nonce"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
    }))
}

async fn jwks(State(state): State<Arc<MockState>>) -> Json<serde_json::Value> {
    let point = state.verifying_point.to_sec1_point(false);
    let x = &point.as_bytes()[1..33];
    let y = &point.as_bytes()[33..65];
    Json(json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "kid": "mock-google-key-1",
            "use": "sig",
            "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        }]
    }))
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    #[serde(rename = "redirect_uri")]
    redirect_uri: String,
    state: String,
    nonce: Option<String>,
}

async fn authorize(
    State(state): State<Arc<MockState>>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    // The mock upstream "authenticates" the user instantly and returns the
    // code; nonce + identity are captured for the later ID token. Identities
    // alternate per hit, so a second round-trip from the same browser comes
    // back as the other account (the switch fixture).
    let hit = state.hits.fetch_add(1, Ordering::SeqCst);
    let identity = state.identities[hit % 2].clone();
    if let Some(nonce) = query.nonce {
        state
            .flows
            .lock()
            .unwrap()
            .insert(MOCK_CODE.to_owned(), FlowCapture { nonce, identity });
    }
    Redirect::to(
        format!(
            "{}?code={}&state={}",
            query.redirect_uri, MOCK_CODE, query.state
        )
        .as_str(),
    )
    .into_response()
}

#[derive(Debug, Serialize)]
struct MockIdClaims {
    iss: String,
    sub: String,
    aud: String,
    azp: String,
    nonce: String,
    email: String,
    email_verified: bool,
    name: Option<String>,
    iat: u64,
    exp: u64,
}

async fn token(
    State(state): State<Arc<MockState>>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    // Client authentication: Basic header (openidconnect default).
    let basic = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok())
        .and_then(|raw| String::from_utf8(raw).ok());
    let credentials = basic.unwrap_or_default();
    let (given_id, given_secret) = credentials.split_once(':').unwrap_or(("", ""));
    if given_id != state.client_id || given_secret != state.client_secret {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        )
            .into_response();
    }

    // Form body: grant_type=authorization_code&code=...&...
    let mut code = String::new();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "code" {
                code = v.to_owned();
            }
        }
    }

    let capture = {
        let flows = state.flows.lock().unwrap();
        flows.get(&code).cloned()
    };
    if code != MOCK_CODE || capture.is_none() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        )
            .into_response();
    }
    let capture = capture.unwrap();
    let identity = capture.identity;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = MockIdClaims {
        iss: state.base_url.clone(),
        sub: identity.subject,
        aud: state.client_id.clone(),
        azp: state.client_id.clone(),
        nonce: capture.nonce,
        email: identity.email,
        email_verified: identity.email_verified,
        name: identity.name,
        iat: now,
        exp: now + 300,
    };
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("mock-google-key-1".to_owned());
    let id_token = jsonwebtoken::encode(&header, &claims, &state.signing_key).unwrap();

    Json(json!({
        "access_token": "mock-access-token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token,
        "scope": "openid email profile",
    }))
    .into_response()
}
