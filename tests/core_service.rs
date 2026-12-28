mod common;

use common::{get_test_settings, setup_test_db};
use sea_orm::{ActiveModelTrait, Set};
use std::sync::Arc;
use xauth_core::config::{
    AuthFlowSettings, RateLimitSettings, SecuritySettings, SessionIpCheckMode, Settings,
};
use xauth_core::db::UserRepository;
use xauth_core::protocol::{
    AuthErrorCode, AuthStepRequest, EndSessionRequest, ForcePasswordChangeRequest,
    OAuthRevokeRequest, OAuthTokenRequest, PlayerInfoRequest, SessionRequest,
};
use xauth_core::transport::rpc::XAuthCoreService;

#[tokio::test]
async fn test_process_auth_step_init_register() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = AuthStepRequest {
        username: "new_player".into(),
        step_type: "init".into(),
        input_data: "".into(),
        ip_address: "127.0.0.1".into(),
        flow_token: "".into(),
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();

    assert!(resp.success);
    assert_eq!(resp.next_action, "require_password");
    assert!(!resp.flow_token.is_empty());
    assert!(resp.session_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_init_login() {
    let db = setup_test_db().await;

    let repo = UserRepository::new(db.clone());
    repo.create_user("existing_player", "hash").await.unwrap();

    let settings = get_test_settings();
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = AuthStepRequest {
        username: "existing_player".into(),
        step_type: "init".into(),
        input_data: "".into(),
        ip_address: "127.0.0.1".into(),
        flow_token: "".into(),
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();

    assert!(resp.success);
    assert_eq!(resp.next_action, "require_password");
    assert!(!resp.flow_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_password_correct() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let password_hash =
        xauth_core::services::hash::hash_password("correct_password", &settings.password_hashing)
            .unwrap();

    let repo = UserRepository::new(db.clone());
    repo.create_user("player1", &password_hash).await.unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "player1",
        "login",
        0,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "player1".into(),
        step_type: "password".into(),
        input_data: "correct_password".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(resp.success);
    assert_eq!(resp.message, "Successfully authenticated!");
    assert_eq!(resp.next_action, "authenticated");
    assert!(!resp.session_token.is_empty());
    assert!(resp.flow_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_password_incorrect() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let password_hash =
        xauth_core::services::hash::hash_password("correct_password", &settings.password_hashing)
            .unwrap();

    let repo = UserRepository::new(db.clone());
    repo.create_user("player2", &password_hash).await.unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "player2",
        "login",
        0,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "player2".into(),
        step_type: "password".into(),
        input_data: "wrong_password".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(!resp.success);
    assert_eq!(resp.message, "Invalid password!");
    assert_eq!(
        resp.error_code,
        AuthErrorCode::AuthErrorInvalidPassword as i32
    );
    assert!(!resp.flow_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_password_locked_account() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let password_hash =
        xauth_core::services::hash::hash_password("correct_password", &settings.password_hashing)
            .unwrap();

    let new_user = xauth_core::db::entities::users::ActiveModel {
        username: Set("locked_player".into()),
        password_hash: Set(password_hash),
        failed_attempts: Set(5),
        is_banned: Set(false),
        must_change_password: Set(false),
        ..Default::default()
    };
    new_user.insert(&db).await.unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "locked_player",
        "login",
        0,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "locked_player".into(),
        step_type: "password".into(),
        input_data: "correct_password".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(!resp.success);
    assert_eq!(
        resp.error_code,
        AuthErrorCode::AuthErrorAccountLocked as i32
    );
    assert!(resp.message.contains("locked"));
}

#[tokio::test]
async fn test_process_auth_step_register_success() {
    let db = setup_test_db().await;
    let settings = Arc::new(Settings {
        auth_flow: AuthFlowSettings {
            register_chain: vec!["register".into()],
            ..get_test_settings().auth_flow.clone()
        },
        ..get_test_settings().as_ref().clone()
    });
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "new_player",
        "register",
        0,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "new_player".into(),
        step_type: "register".into(),
        input_data: "my_password".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(resp.success);
    assert_eq!(resp.message, "Successfully authenticated!");
    assert_eq!(resp.next_action, "authenticated");
    assert!(!resp.session_token.is_empty());
    assert!(resp.flow_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_register_user_exists() {
    let db = setup_test_db().await;

    let repo = UserRepository::new(db.clone());
    repo.create_user("existing_player", "hash").await.unwrap();

    let settings = Arc::new(Settings {
        auth_flow: AuthFlowSettings {
            register_chain: vec!["register".into()],
            ..get_test_settings().auth_flow.clone()
        },
        ..get_test_settings().as_ref().clone()
    });
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "existing_player",
        "register",
        0,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "existing_player".into(),
        step_type: "register".into(),
        input_data: "my_password".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(!resp.success);
    assert_eq!(resp.message, "User already exists!");
    assert_eq!(
        resp.error_code,
        AuthErrorCode::AuthErrorUserAlreadyExists as i32
    );
}

#[tokio::test]
async fn test_process_auth_step_totp_skip() {
    let db = setup_test_db().await;
    let settings = Arc::new(Settings {
        auth_flow: AuthFlowSettings {
            login_chain: vec!["password".into(), "totp".into()],
            ..get_test_settings().auth_flow.clone()
        },
        ..get_test_settings().as_ref().clone()
    });

    let repo = UserRepository::new(db.clone());
    repo.create_user("player_no_2fa", "hash").await.unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "player_no_2fa",
        "login",
        1,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "player_no_2fa".into(),
        step_type: "totp".into(),
        input_data: "".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(resp.success);
    assert_eq!(resp.message, "Successfully authenticated!");
    assert_eq!(resp.next_action, "authenticated");
    assert!(!resp.session_token.is_empty());
    assert!(resp.flow_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_custom_step() {
    let db = setup_test_db().await;
    let settings = Arc::new(Settings {
        auth_flow: AuthFlowSettings {
            login_chain: vec!["captcha".into(), "password".into()],
            ..get_test_settings().auth_flow.clone()
        },
        ..get_test_settings().as_ref().clone()
    });
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "player1",
        "login",
        0,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "player1".into(),
        step_type: "captcha_complete".into(),
        input_data: "".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(resp.success);
    assert_eq!(resp.error_code, AuthErrorCode::AuthErrorNone as i32);
    assert!(!resp.flow_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_custom_step_invalid() {
    let db = setup_test_db().await;
    let settings = Arc::new(Settings {
        auth_flow: AuthFlowSettings {
            login_chain: vec!["captcha".into(), "password".into()],
            ..get_test_settings().auth_flow.clone()
        },
        ..get_test_settings().as_ref().clone()
    });
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let flow_token = xauth_core::services::jwt::generate_flow_token(
        "player1",
        "login",
        0,
        &settings.jwt.secret,
        600,
    )
    .unwrap();

    let req = AuthStepRequest {
        username: "player1".into(),
        step_type: "wrong_step".into(),
        input_data: "".into(),
        ip_address: "127.0.0.1".into(),
        flow_token,
        server_id: "test_server".into(),
    };

    let resp = service.process_auth_step(req).await.unwrap();
    assert!(!resp.success);
    assert_eq!(resp.error_code, AuthErrorCode::AuthErrorInvalidStep as i32);
    assert!(!resp.flow_token.is_empty());
}

#[tokio::test]
async fn test_process_auth_step_rate_limited_username() {
    let db = setup_test_db().await;
    let base = get_test_settings();
    let settings = Arc::new(Settings {
        rate_limit: RateLimitSettings {
            enabled: true,
            max_attempts_per_ip: 10,
            max_attempts_per_username: 1,
            window_seconds: 60,
        },
        ..base.as_ref().clone()
    });
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req1 = AuthStepRequest {
        username: "rate_user".into(),
        step_type: "init".into(),
        input_data: "".into(),
        ip_address: "127.0.0.1".into(),
        flow_token: "".into(),
        server_id: "test_server".into(),
    };
    let resp1 = service.process_auth_step(req1).await.unwrap();
    assert!(resp1.success);

    let req2 = AuthStepRequest {
        username: "rate_user".into(),
        step_type: "init".into(),
        input_data: "".into(),
        ip_address: "127.0.0.1".into(),
        flow_token: "".into(),
        server_id: "test_server".into(),
    };
    let resp2 = service.process_auth_step(req2).await.unwrap();
    assert!(!resp2.success);
    assert_eq!(
        resp2.error_code,
        AuthErrorCode::AuthErrorRateLimitedUsername as i32
    );
}

#[tokio::test]
async fn test_process_auth_step_rate_limited_ip() {
    let db = setup_test_db().await;
    let base = get_test_settings();
    let settings = Arc::new(Settings {
        rate_limit: RateLimitSettings {
            enabled: true,
            max_attempts_per_ip: 1,
            max_attempts_per_username: 10,
            window_seconds: 60,
        },
        ..base.as_ref().clone()
    });
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req1 = AuthStepRequest {
        username: "ip_user_1".into(),
        step_type: "init".into(),
        input_data: "".into(),
        ip_address: "10.0.0.5".into(),
        flow_token: "".into(),
        server_id: "test_server".into(),
    };
    let resp1 = service.process_auth_step(req1).await.unwrap();
    assert!(resp1.success);

    let req2 = AuthStepRequest {
        username: "ip_user_2".into(),
        step_type: "init".into(),
        input_data: "".into(),
        ip_address: "10.0.0.5".into(),
        flow_token: "".into(),
        server_id: "test_server".into(),
    };
    let resp2 = service.process_auth_step(req2).await.unwrap();
    assert!(!resp2.success);
    assert_eq!(
        resp2.error_code,
        AuthErrorCode::AuthErrorRateLimitedIp as i32
    );
}

#[tokio::test]
async fn test_validate_session() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let repo = UserRepository::new(db.clone());

    repo.create_user("session_user", "hash").await.unwrap();
    let user = repo
        .get_user_by_name("session_user")
        .await
        .unwrap()
        .unwrap();

    let token = xauth_core::services::jwt::generate_jwt(
        "session_user",
        &settings.jwt.secret,
        settings.jwt.session_ttl,
    )
    .unwrap();

    repo.create_session(
        user.id,
        &token,
        "127.0.0.1",
        settings.jwt.session_ttl as i64,
    )
    .await
    .unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = SessionRequest {
        session_token: token,
        ip_address: "127.0.0.1".into(),
    };

    let resp = service.validate_session(req).await.unwrap();
    assert!(resp.is_valid);
    assert_eq!(resp.username, "session_user");
    assert!(resp.expires_at > 0);
}

#[tokio::test]
async fn test_end_session() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let repo = UserRepository::new(db.clone());

    repo.create_user("session_user2", "hash").await.unwrap();
    let user = repo
        .get_user_by_name("session_user2")
        .await
        .unwrap()
        .unwrap();

    let token = xauth_core::services::jwt::generate_jwt(
        "session_user2",
        &settings.jwt.secret,
        settings.jwt.session_ttl,
    )
    .unwrap();

    repo.create_session(
        user.id,
        &token,
        "127.0.0.1",
        settings.jwt.session_ttl as i64,
    )
    .await
    .unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = EndSessionRequest {
        username: "session_user2".into(),
        session_token: token.clone(),
    };

    let resp = service.end_session(req).await.unwrap();
    assert!(resp.success);

    let req = SessionRequest {
        session_token: token,
        ip_address: "127.0.0.1".into(),
    };

    let resp = service.validate_session(req).await.unwrap();
    assert!(!resp.is_valid);
}

async fn setup_session_service(
    mode: SessionIpCheckMode,
    username: &str,
    session_ip: &str,
) -> (UserRepository, XAuthCoreService, String) {
    let db = setup_test_db().await;
    let base_settings = get_test_settings();
    let settings = Arc::new(Settings {
        security: SecuritySettings {
            session_ip_check: mode,
            ..base_settings.security.clone()
        },
        ..base_settings.as_ref().clone()
    });
    let repo = UserRepository::new(db.clone());
    repo.create_user(username, "hash").await.unwrap();

    let user = repo.get_user_by_name(username).await.unwrap().unwrap();
    let token = xauth_core::services::jwt::generate_jwt(
        username,
        &settings.jwt.secret,
        settings.jwt.session_ttl,
    )
    .unwrap();
    repo.create_session(user.id, &token, session_ip, settings.jwt.session_ttl as i64)
        .await
        .unwrap();

    let rsa_key = Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
        &settings.jwt.rsa_private_key_path,
    ));
    let service = XAuthCoreService::new(db, settings, rsa_key).await;

    (repo, service, token)
}

#[tokio::test]
async fn test_validate_session_strict_ip_mismatch() {
    let (_, service, token) =
        setup_session_service(SessionIpCheckMode::Strict, "strict_user", "192.168.1.10").await;

    let mismatch_req = SessionRequest {
        session_token: token.clone(),
        ip_address: "192.168.1.20".into(),
    };
    let mismatch_resp = service.validate_session(mismatch_req).await.unwrap();
    assert!(!mismatch_resp.is_valid);

    let valid_req = SessionRequest {
        session_token: token,
        ip_address: "192.168.1.10".into(),
    };
    let valid_resp = service.validate_session(valid_req).await.unwrap();
    assert!(valid_resp.is_valid);
    assert_eq!(valid_resp.username, "strict_user");
}

#[tokio::test]
async fn test_validate_session_strict_empty_ip_rejected() {
    let (_, service, token) =
        setup_session_service(SessionIpCheckMode::Strict, "empty_ip", "192.168.1.10").await;

    let req = SessionRequest {
        session_token: token,
        ip_address: String::new(),
    };
    let resp = service.validate_session(req).await.unwrap();
    assert!(!resp.is_valid);
}

#[tokio::test]
async fn test_validate_session_ipv4_mapped_ipv6_match() {
    let (_, service, token) = setup_session_service(
        SessionIpCheckMode::Strict,
        "mapped_user",
        "::ffff:192.168.1.10",
    )
    .await;

    let req = SessionRequest {
        session_token: token,
        ip_address: "192.168.1.10".into(),
    };
    let resp = service.validate_session(req).await.unwrap();
    assert!(resp.is_valid);
    assert_eq!(resp.username, "mapped_user");
}

#[tokio::test]
async fn test_validate_session_subnet_mode() {
    let (_, service_v4, token_v4) =
        setup_session_service(SessionIpCheckMode::Subnet, "subnet_v4", "10.20.30.40").await;

    let same_v4 = SessionRequest {
        session_token: token_v4.clone(),
        ip_address: "10.20.30.99".into(),
    };
    assert!(service_v4.validate_session(same_v4).await.unwrap().is_valid);

    let diff_v4 = SessionRequest {
        session_token: token_v4,
        ip_address: "10.20.31.40".into(),
    };
    assert!(!service_v4.validate_session(diff_v4).await.unwrap().is_valid);

    let (_, service_v6, token_v6) = setup_session_service(
        SessionIpCheckMode::Subnet,
        "subnet_v6",
        "2001:db8:85a3:1::1",
    )
    .await;

    let same_v6 = SessionRequest {
        session_token: token_v6.clone(),
        ip_address: "2001:db8:85a3:1::abcd".into(),
    };
    assert!(service_v6.validate_session(same_v6).await.unwrap().is_valid);

    let diff_v6 = SessionRequest {
        session_token: token_v6,
        ip_address: "2001:db8:85a3:2::1".into(),
    };
    assert!(!service_v6.validate_session(diff_v6).await.unwrap().is_valid);
}

#[tokio::test]
async fn test_validate_session_off_mode_allows_different_ip() {
    let (_, service, token) =
        setup_session_service(SessionIpCheckMode::Off, "off_user", "192.168.1.10").await;

    let req = SessionRequest {
        session_token: token,
        ip_address: "10.0.0.1".into(),
    };
    let resp = service.validate_session(req).await.unwrap();
    assert!(resp.is_valid);
    assert_eq!(resp.username, "off_user");
}

#[tokio::test]
async fn test_validate_session_rejects_banned_user() {
    let (repo, service, token) =
        setup_session_service(SessionIpCheckMode::Strict, "banned_user", "127.0.0.1").await;
    let user = repo.get_user_by_name("banned_user").await.unwrap().unwrap();
    repo.set_banned(user.id, true).await.unwrap();

    let req = SessionRequest {
        session_token: token,
        ip_address: "127.0.0.1".into(),
    };
    let resp = service.validate_session(req).await.unwrap();
    assert!(!resp.is_valid);
}

#[tokio::test]
async fn test_validate_session_rejects_force_password_change() {
    let (repo, service, token) =
        setup_session_service(SessionIpCheckMode::Strict, "pw_reset_user", "127.0.0.1").await;
    let user = repo
        .get_user_by_name("pw_reset_user")
        .await
        .unwrap()
        .unwrap();
    repo.set_must_change_password(user.id, true).await.unwrap();

    let req = SessionRequest {
        session_token: token,
        ip_address: "127.0.0.1".into(),
    };
    let resp = service.validate_session(req).await.unwrap();
    assert!(!resp.is_valid);
}

#[tokio::test]
async fn test_generate_oauth_token() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let repo = UserRepository::new(db.clone());

    repo.create_oauth_client(
        "Test Client",
        "my_client",
        "my_secret",
        "http://localhost/callback",
    )
    .await
    .unwrap();
    repo.create_user("oauth_user2", "hash").await.unwrap();

    let sub = serde_json::to_string(&serde_json::json!({
        "u": "oauth_user2",
        "c": "my_client",
        "r": "http://localhost/callback"
    }))
    .unwrap();

    let code = xauth_core::services::jwt::generate_jwt(
        &sub,
        &settings.jwt.secret,
        settings.jwt.auth_code_ttl,
    )
    .unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = OAuthTokenRequest {
        client_id: "my_client".into(),
        client_secret: "my_secret".into(),
        code,
        redirect_uri: "http://localhost/callback".into(),
    };

    let resp = service.generate_oauth_token(req).await.unwrap();
    assert!(resp.success);
    assert!(!resp.access_token.is_empty());
    assert!(!resp.refresh_token.is_empty());
    assert!(resp.expires_in > 0);
}

#[tokio::test]
async fn test_generate_o_auth_token_invalid_client() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = OAuthTokenRequest {
        client_id: "bad_client".into(),
        client_secret: "bad_secret".into(),
        code: "some_code".into(),
        redirect_uri: "http://localhost/callback".into(),
    };

    let resp = service.generate_oauth_token(req).await.unwrap();
    assert!(!resp.success);
    assert_eq!(resp.error, "invalid_client");
}

#[tokio::test]
async fn test_generate_o_auth_token_invalid_code() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let repo = UserRepository::new(db.clone());

    repo.create_oauth_client(
        "Test Client",
        "my_client2",
        "my_secret2",
        "http://localhost/callback",
    )
    .await
    .unwrap();

    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = OAuthTokenRequest {
        client_id: "my_client2".into(),
        client_secret: "my_secret2".into(),
        code: "not_a_valid_jwt".into(),
        redirect_uri: "http://localhost/callback".into(),
    };

    let resp = service.generate_oauth_token(req).await.unwrap();
    assert!(!resp.success);
    assert_eq!(resp.error, "invalid_grant");
}

#[tokio::test]
async fn test_revoke_oauth_token() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let repo = UserRepository::new(db.clone());

    repo.create_oauth_client("Test Client", "client1", "secret1", "http://localhost")
        .await
        .unwrap();
    repo.create_user("oauth_user", "hash").await.unwrap();

    let token = xauth_core::services::jwt::generate_jwt(
        "oauth_user",
        &settings.jwt.secret,
        settings.jwt.access_token_ttl,
    )
    .unwrap();

    repo.create_oauth_token(
        "client1",
        repo.get_user_by_name("oauth_user")
            .await
            .unwrap()
            .unwrap()
            .id,
        &token,
        None,
        settings.jwt.access_token_ttl as i64,
        "openid",
    )
    .await
    .unwrap();

    let service = XAuthCoreService::new(
        db.clone(),
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = OAuthRevokeRequest {
        token: token.clone(),
        client_id: "client1".into(),
    };

    let resp = service.revoke_oauth_token(req).await.unwrap();
    assert!(resp.success);

    let claims = xauth_core::services::jwt::validate_jwt(&token, &settings.jwt.secret).unwrap();
    assert!(
        repo.is_token_blacklisted(&claims.jti).await.unwrap(),
        "Token should be blacklisted after revocation"
    );
}

#[tokio::test]
async fn test_get_player_info_not_found() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = PlayerInfoRequest {
        target_username: "unknown".into(),
        requestor_id: "admin".into(),
    };

    let resp = service.get_player_info(req).await.unwrap();
    assert!(!resp.exists);
    assert_eq!(resp.username, "unknown");
}

#[tokio::test]
async fn test_get_player_info_exists() {
    let db = setup_test_db().await;

    let repo = UserRepository::new(db.clone());
    repo.create_user("known_user", "hash").await.unwrap();
    let user = repo.get_user_by_name("known_user").await.unwrap().unwrap();
    repo.set_banned(user.id, true).await.unwrap();

    let settings = get_test_settings();
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = PlayerInfoRequest {
        target_username: "known_user".into(),
        requestor_id: "admin".into(),
    };

    let resp = service.get_player_info(req).await.unwrap();
    assert!(resp.exists);
    assert_eq!(resp.username, "known_user");
    assert!(resp.is_banned);
}

#[tokio::test]
async fn test_force_password_change() {
    let db = setup_test_db().await;

    let repo = UserRepository::new(db.clone());
    repo.create_user("force_pw_player", "hash").await.unwrap();

    let settings = get_test_settings();
    let service = XAuthCoreService::new(
        db.clone(),
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = ForcePasswordChangeRequest {
        target_username: "force_pw_player".into(),
        immediate_kick: false,
    };

    let resp = service.force_password_change(req).await.unwrap();
    assert!(resp.success);

    let user = repo
        .get_user_by_name("force_pw_player")
        .await
        .unwrap()
        .unwrap();
    assert!(user.must_change_password);
}

#[tokio::test]
async fn test_force_password_change_user_not_found() {
    let db = setup_test_db().await;
    let settings = get_test_settings();
    let service = XAuthCoreService::new(
        db,
        settings.clone(),
        std::sync::Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
            &settings.jwt.rsa_private_key_path,
        )),
    )
    .await;

    let req = ForcePasswordChangeRequest {
        target_username: "nonexistent".into(),
        immediate_kick: false,
    };

    let resp = service.force_password_change(req).await.unwrap();
    assert!(!resp.success);
}

#[tokio::test]
async fn proxy_session_checks_identity_rebinding_and_revocation() {
    use xauth_core::protocol::{BindProxySessionRequest, ProxySessionRequest};
    let (repo, service, token) =
        setup_session_service(SessionIpCheckMode::Strict, "Alex", "192.0.2.1").await;
    let req = ProxySessionRequest {
        username: "alex".into(),
        ip_address: "192.0.2.1".into(),
        connection_id: "a".repeat(64),
    };
    let bind = |connection| {
        service.bind_proxy_session(BindProxySessionRequest {
            connection,
            session_token: token.clone(),
        })
    };
    assert!(bind(ProxySessionRequest {
        connection_id: "short".into(),
        ..req.clone()
    })
    .await
    .is_err());
    let other = ProxySessionRequest {
        username: "Bob".into(),
        ..req.clone()
    };
    assert!(!bind(other.clone()).await.unwrap().is_valid);
    assert!(bind(req.clone()).await.unwrap().is_valid);
    assert!(bind(req.clone()).await.unwrap().is_valid);
    for invalid in [
        other,
        ProxySessionRequest {
            ip_address: "192.0.2.2".into(),
            ..req.clone()
        },
        ProxySessionRequest {
            connection_id: "b".repeat(64),
            ..req.clone()
        },
    ] {
        assert!(
            !service
                .resume_proxy_session(invalid.clone())
                .await
                .unwrap()
                .is_valid
        );
        assert!(!service.end_proxy_session(invalid).await.unwrap().success);
    }
    let next = ProxySessionRequest {
        connection_id: "c".repeat(64),
        ..req.clone()
    };
    assert!(bind(next.clone()).await.unwrap().is_valid);
    assert!(!service.resume_proxy_session(req).await.unwrap().is_valid);
    assert!(
        service
            .resume_proxy_session(next.clone())
            .await
            .unwrap()
            .is_valid
    );
    let user = repo.get_user_by_name("Alex").await.unwrap().unwrap();
    repo.set_must_change_password(user.id, true).await.unwrap();
    repo.set_must_change_password(user.id, false).await.unwrap();
    assert!(
        !service
            .resume_proxy_session(next.clone())
            .await
            .unwrap()
            .is_valid
    );
    assert!(!bind(next.clone()).await.unwrap().is_valid);
    repo.create_session(user.id, &token, "192.0.2.1", 3600)
        .await
        .unwrap();
    assert!(bind(next.clone()).await.unwrap().is_valid);
    repo.set_banned(user.id, true).await.unwrap();
    repo.set_banned(user.id, false).await.unwrap();
    assert!(
        !service
            .resume_proxy_session(next.clone())
            .await
            .unwrap()
            .is_valid
    );
    repo.create_session(user.id, &token, "192.0.2.1", -1)
        .await
        .unwrap();
    assert!(!bind(next).await.unwrap().is_valid);
}

#[tokio::test]
async fn proxy_session_migration_preserves_existing_tokens() {
    use sea_orm_migration::MigratorTrait;
    use xauth_core::migrator::Migrator;
    let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, Some(7)).await.unwrap();
    let repo = UserRepository::new(db.clone());
    repo.create_user("Alex", "hash").await.unwrap();
    let user = repo.get_user_by_name("Alex").await.unwrap().unwrap();
    use sea_orm::ConnectionTrait;
    db.execute_unprepared(&format!("INSERT INTO sessions (user_id, session_token, ip_address, created_at, expires_at) VALUES ({}, 'old', '127.0.0.1', 1, 2)",user.id)).await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    assert!(repo
        .get_session("old")
        .await
        .unwrap()
        .unwrap()
        .proxy_connection
        .is_none());
    assert!(repo
        .sessions()
        .bind_connection("old", &"a".repeat(64))
        .await
        .unwrap());
    Migrator::down(&db, Some(1)).await.unwrap();
}
