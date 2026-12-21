use crate::transport::web::state::AppState;
use axum::{extract::State, response::IntoResponse, Json};

pub async fn jwks_get(State(state): State<AppState>) -> impl IntoResponse {
    Json(crate::services::jwt::get_jwks(&state.rsa_key))
}

pub async fn discovery_get(State(state): State<AppState>) -> impl IntoResponse {
    let base_url = state.settings.web.issuer_url.trim_end_matches('/');
    Json(serde_json::json!({
        "issuer": base_url,
        "authorization_endpoint": format!("{}/authorize", base_url),
        "token_endpoint": format!("{}/token", base_url),
        "userinfo_endpoint": format!("{}/user", base_url),
        "introspection_endpoint": format!("{}/introspect", base_url),
        "revocation_endpoint": format!("{}/revoke", base_url),
        "jwks_uri": format!("{}/jwks", base_url),
        "scopes_supported": ["openid", "profile"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "id_token_signing_alg_values_supported": ["RS256"]
    }))
}
