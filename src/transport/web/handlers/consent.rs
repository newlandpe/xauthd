use crate::db::UserRepository;
use crate::transport::web::{
    dto::{ConsentForm, LoginQuery},
    state::AppState,
    templates::{get_username_from_cookie, render_template},
};
use axum::{
    extract::{Form, Query, State},
    response::IntoResponse,
};

pub async fn consent_get(
    headers: axum::http::HeaderMap,
    State(state): State<AppState>,
    Query(q): Query<LoginQuery>,
) -> impl IntoResponse {
    let username = match get_username_from_cookie(&headers, &state) {
        Some(u) => u,
        None => return axum::response::Redirect::to("/login").into_response(),
    };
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

    let client_name = if client.name.is_empty() {
        client_id
    } else {
        client.name.as_str()
    };

    let raw_scope = q
        .scope
        .filter(|s| !s.is_empty())
        .or(client.allowed_scopes)
        .unwrap_or_else(|| "profile".to_string());
    let scopes_list = raw_scope.split_whitespace().collect::<Vec<_>>().join(", ");

    let ctx = minijinja::context! {
        client_id => client_id,
        client_name => client_name,
        redirect_uri => q.redirect_uri.unwrap_or_default(),
        state => q.state.unwrap_or_default(),
        username => username,
        scope => raw_scope,
        scopes_list => scopes_list,
        code_challenge => q.code_challenge.unwrap_or_default(),
        code_challenge_method => q.code_challenge_method.unwrap_or_default(),
        nonce => q.nonce.unwrap_or_default(),
    };

    match render_template(&state.templates_dir, "consent.html", ctx) {
        Ok(html) => html.into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

pub async fn consent_post(
    headers: axum::http::HeaderMap,
    State(state): State<AppState>,
    Form(f): Form<ConsentForm>,
) -> impl IntoResponse {
    if f.action == "approve" {
        let username = match get_username_from_cookie(&headers, &state) {
            Some(u) => u,
            None => return axum::response::Redirect::to("/login").into_response(),
        };
        let subject = match serde_json::to_string(&serde_json::json!({
            "u": username,
            "c": f.client_id,
            "r": f.redirect_uri,
            "s": f.scope,
            "cc": f.code_challenge,
            "ccm": f.code_challenge_method,
            "n": f.nonce
        })) {
            Ok(s) => s,
            Err(_) => {
                let url = format!(
                    "{}?error=server_error&error_description=Failed+to+serialize+subject&state={}",
                    f.redirect_uri, f.state
                );
                return axum::response::Redirect::to(&url).into_response();
            }
        };
        let code = match crate::services::jwt::generate_jwt(
            &subject,
            &state.settings.jwt.secret,
            state.settings.jwt.auth_code_ttl,
        ) {
            Ok(c) => c,
            Err(_) => {
                let url = format!(
                    "{}?error=server_error&error_description=Failed+to+generate+token&state={}",
                    f.redirect_uri, f.state
                );
                return axum::response::Redirect::to(&url).into_response();
            }
        };
        let url = format!("{}?code={}&state={}", f.redirect_uri, code, f.state);
        axum::response::Redirect::to(&url).into_response()
    } else {
        let url = format!("{}?error=access_denied&state={}", f.redirect_uri, f.state);
        axum::response::Redirect::to(&url).into_response()
    }
}
