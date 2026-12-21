use crate::db::UserRepository;
use crate::transport::web::{dto::LoginQuery, state::AppState, templates::render_template};
use axum::{
    extract::{Query, State},
    response::IntoResponse,
};

pub async fn authorize_get(
    State(state): State<AppState>,
    Query(q): Query<LoginQuery>,
) -> impl IntoResponse {
    let repo = UserRepository::new(state.db.clone());

    let client_id = match q.client_id.as_deref().filter(|s| !s.is_empty()) {
        Some(id) => id,
        None => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Missing client_id parameter",
            )
                .into_response();
        }
    };

    let redirect_uri = match q.redirect_uri.as_deref().filter(|s| !s.is_empty()) {
        Some(uri) => uri,
        None => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Missing redirect_uri parameter",
            )
                .into_response();
        }
    };

    let scope = match &q.scope {
        Some(s) if !s.is_empty() => s.clone(),
        _ => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Missing scope parameter",
            )
                .into_response();
        }
    };

    let client = match repo.get_oauth_client(client_id).await {
        Ok(Some(c)) => c,
        _ => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "The provided client_id is not registered.",
            )
                .into_response();
        }
    };

    let redirect_allowed = client
        .redirect_uris
        .split([',', ' ', '\n'])
        .map(str::trim)
        .any(|u| !u.is_empty() && u == redirect_uri);
    if !redirect_allowed {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "The provided redirect_uri is not allowed for this client.",
        )
            .into_response();
    }

    let code_challenge_method = q.code_challenge_method.as_deref().unwrap_or("");
    if !matches!(code_challenge_method, "S256" | "plain" | "") {
        let sep: char = if redirect_uri.contains('?') { '&' } else { '?' };
        let url = format!(
            "{}{}error=invalid_request&state={}",
            redirect_uri,
            sep,
            q.state.clone().unwrap_or_default()
        );
        return axum::response::Redirect::to(&url).into_response();
    }

    let requested_scopes: Vec<&str> = scope.split_whitespace().collect();
    if requested_scopes.contains(&"openid") && q.nonce.is_none() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "nonce parameter is required for OpenID Connect requests",
        )
            .into_response();
    }

    let allowed = client
        .allowed_scopes
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .chain(std::iter::once("openid"))
        .collect::<Vec<_>>();
    for req_scope in &requested_scopes {
        if !allowed.contains(req_scope) {
            let sep: char = if redirect_uri.contains('?') { '&' } else { '?' };
            let url = format!(
                "{}{}error=invalid_scope&state={}",
                redirect_uri,
                sep,
                q.state.clone().unwrap_or_default()
            );
            return axum::response::Redirect::to(&url).into_response();
        }
    }

    let client_name = if client.name.is_empty() {
        client_id
    } else {
        client.name.as_str()
    };

    let ctx = minijinja::context! {
        error => q.error,
        client_id => client_id,
        client_name => client_name,
        redirect_uri => redirect_uri,
        scope => scope,
        state => q.state.unwrap_or_default(),
        code_challenge => q.code_challenge.unwrap_or_default(),
        code_challenge_method => q.code_challenge_method.unwrap_or_default(),
        nonce => q.nonce.unwrap_or_default(),
    };

    match render_template(&state.templates_dir, "login.html", ctx) {
        Ok(html) => html.into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}
