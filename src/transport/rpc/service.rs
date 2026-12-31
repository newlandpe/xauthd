use crate::db::UserRepository;
use crate::protocol::{
    AuthErrorCode, AuthStepRequest, AuthStepResponse, BindProxySessionRequest, ClientMap,
    CommandType, CoreCommand, EndSessionRequest, EndSessionResponse, ForcePasswordChangeRequest,
    ForcePasswordChangeResponse, ManageAccountRequest, ManageAccountResponse, OAuthRevokeRequest,
    OAuthRevokeResponse, OAuthTokenRequest, OAuthTokenResponse, PendingScopeMap, PlayerInfoRequest,
    PlayerInfoResponse, ProxySessionRequest, ServiceError, SessionRequest, SessionResponse,
};
use sea_orm::DatabaseConnection;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

fn auth_error_response(error_code: AuthErrorCode, message: String) -> AuthStepResponse {
    AuthStepResponse {
        success: false,
        message,
        next_action: String::new(),
        session_token: String::new(),
        flow_token: String::new(),
        action_payload: String::new(),
        error_code: error_code as i32,
    }
}

#[derive(Clone)]
pub struct XAuthCoreService {
    db: DatabaseConnection,
    settings: Arc<crate::config::Settings>,
    rsa_key: Arc<rsa::RsaPrivateKey>,
    pub clients: ClientMap,
    pub pending_scope_requests: PendingScopeMap,
    pub rate_limiter: crate::services::rate_limit::RateLimiter,
    pub bus: Arc<crate::services::bus::MessageBus>,
}

impl XAuthCoreService {
    pub fn settings(&self) -> &crate::config::Settings {
        &self.settings
    }

    pub async fn new(
        db: DatabaseConnection,
        settings: Arc<crate::config::Settings>,
        rsa_key: Arc<rsa::RsaPrivateKey>,
    ) -> Self {
        let rate_limiter =
            crate::services::rate_limit::RateLimiter::new(settings.rate_limit.clone());
        let clients = Arc::new(RwLock::new(HashMap::new()));

        let bus = if settings.redis.enabled {
            let redis_bus =
                crate::services::bus::redis::RedisBus::new(&settings.redis.url, clients.clone())
                    .await
                    .expect("Failed to connect to Redis MessageBus");
            Arc::new(crate::services::bus::MessageBus::Redis(redis_bus))
        } else {
            Arc::new(crate::services::bus::MessageBus::Local(
                crate::services::bus::local::LocalBus::new(clients.clone()),
            ))
        };

        Self {
            db,
            settings,
            rsa_key,
            clients,
            pending_scope_requests: Arc::new(RwLock::new(HashMap::new())),
            rate_limiter,
            bus,
        }
    }

    fn oauth_service(&self) -> crate::services::oauth::OAuthService {
        crate::services::oauth::OAuthService::new(
            UserRepository::new(self.db.clone()),
            self.settings.clone(),
            self.rsa_key.clone(),
        )
    }

    pub async fn process_auth_step(
        &self,
        req: AuthStepRequest,
    ) -> Result<AuthStepResponse, ServiceError> {
        let ip = req.ip_address.clone();
        if let Err(e) = self
            .rate_limiter
            .check(&crate::services::rate_limit::RateLimitType::Ip(ip))
            .await
        {
            return Ok(auth_error_response(
                AuthErrorCode::AuthErrorRateLimitedIp,
                e.into(),
            ));
        }

        if let Err(e) = self
            .rate_limiter
            .check(&crate::services::rate_limit::RateLimitType::Username(
                req.username.clone(),
            ))
            .await
        {
            return Ok(auth_error_response(
                AuthErrorCode::AuthErrorRateLimitedUsername,
                e.into(),
            ));
        }

        let auth_flow = crate::services::auth_flow::AuthFlowService::new(
            UserRepository::new(self.db.clone()),
            self.settings.clone(),
        );

        let input = crate::services::auth_flow::AuthStepInput {
            username: req.username,
            step_type: req.step_type,
            input_data: req.input_data,
            flow_token: req.flow_token,
            ip_address: req.ip_address,
        };

        match auth_flow.process_step(input).await {
            Ok(result) => Ok(AuthStepResponse {
                success: result.success,
                message: result.message,
                next_action: result.next_action,
                session_token: result.session_token,
                flow_token: result.flow_token,
                action_payload: result.action_payload,
                error_code: result.error_code as i32,
            }),
            Err(crate::services::auth_flow::AuthFlowError::Unauthenticated(msg)) => {
                Err(ServiceError::unauthenticated(msg))
            }
            Err(crate::services::auth_flow::AuthFlowError::AccountLocked(msg)) => Ok(
                auth_error_response(AuthErrorCode::AuthErrorAccountLocked, msg),
            ),
            Err(crate::services::auth_flow::AuthFlowError::Internal(msg)) => {
                Err(ServiceError::internal(msg))
            }
            Err(crate::services::auth_flow::AuthFlowError::TotpInit {
                otpauth_uri,
                flow_token,
            }) => Ok(AuthStepResponse {
                success: true,
                message: otpauth_uri,
                next_action: "require_totp".into(),
                session_token: String::new(),
                flow_token,
                action_payload: String::new(),
                error_code: AuthErrorCode::AuthErrorNone as i32,
            }),
        }
    }

    pub async fn validate_session(
        &self,
        req: SessionRequest,
    ) -> Result<SessionResponse, ServiceError> {
        let sessions = crate::services::session::SessionService::new(
            UserRepository::new(self.db.clone()),
            self.settings.clone(),
        );

        let result = sessions.validate(&req.session_token, &req.ip_address).await;
        Ok(SessionResponse {
            is_valid: result.is_valid,
            username: result.username,
            expires_at: result.expires_at,
        })
    }

    pub async fn bind_proxy_session(
        &self,
        req: BindProxySessionRequest,
    ) -> Result<SessionResponse, ServiceError> {
        req.connection.validate()?;
        let validated = self
            .validate_session(SessionRequest {
                session_token: req.session_token.clone(),
                ip_address: req.connection.ip_address,
            })
            .await?;
        if !validated.is_valid
            || !validated
                .username
                .eq_ignore_ascii_case(&req.connection.username)
        {
            return Ok(SessionResponse::default());
        }

        let bound = UserRepository::new(self.db.clone())
            .sessions()
            .bind_connection(&req.session_token, &req.connection.connection_id)
            .await
            .map_err(|_| ServiceError::internal("Could not bind proxy session"))?;
        Ok(if bound {
            validated
        } else {
            SessionResponse::default()
        })
    }

    async fn proxy_session(
        &self,
        req: &ProxySessionRequest,
    ) -> Result<Option<(i64, SessionResponse)>, ServiceError> {
        req.validate()?;
        let repo = UserRepository::new(self.db.clone());
        let Some(row) = repo
            .sessions()
            .by_connection(&req.connection_id)
            .await
            .map_err(|_| ServiceError::internal("Could not read proxy session"))?
        else {
            return Ok(None);
        };
        let sessions = crate::services::session::SessionService::new(repo, self.settings.clone());
        let result = sessions.validate_record(&row, &req.ip_address).await;
        if !result.is_valid || !result.username.eq_ignore_ascii_case(&req.username) {
            return Ok(None);
        }
        Ok(Some((
            row.id,
            SessionResponse {
                is_valid: true,
                username: result.username,
                expires_at: result.expires_at,
            },
        )))
    }

    pub async fn resume_proxy_session(
        &self,
        req: ProxySessionRequest,
    ) -> Result<SessionResponse, ServiceError> {
        Ok(self
            .proxy_session(&req)
            .await?
            .map(|(_, session)| session)
            .unwrap_or_default())
    }

    pub async fn end_proxy_session(
        &self,
        req: ProxySessionRequest,
    ) -> Result<EndSessionResponse, ServiceError> {
        let Some((id, _)) = self.proxy_session(&req).await? else {
            return Ok(EndSessionResponse { success: false });
        };
        let success = UserRepository::new(self.db.clone())
            .sessions()
            .delete_binding(id, &req.connection_id)
            .await
            .map_err(|_| ServiceError::internal("Could not revoke proxy session"))?;
        Ok(EndSessionResponse { success })
    }

    pub async fn end_session(
        &self,
        req: EndSessionRequest,
    ) -> Result<EndSessionResponse, ServiceError> {
        let sessions = crate::services::session::SessionService::new(
            UserRepository::new(self.db.clone()),
            self.settings.clone(),
        );

        sessions.end(&req.session_token).await;
        Ok(EndSessionResponse { success: true })
    }

    pub async fn generate_oauth_token(
        &self,
        req: OAuthTokenRequest,
    ) -> Result<OAuthTokenResponse, ServiceError> {
        let oauth = self.oauth_service();

        let token_req = crate::services::oauth::TokenRequest {
            grant_type: "authorization_code".into(),
            client_id: req.client_id.clone(),
            client_secret: req.client_secret.clone(),
            code: Some(req.code),
            redirect_uri: Some(req.redirect_uri),
            code_verifier: None,
            refresh_token: None,
        };

        if !oauth
            .validate_client(&req.client_id, &req.client_secret)
            .await
        {
            return Ok(OAuthTokenResponse {
                success: false,
                access_token: String::new(),
                refresh_token: String::new(),
                expires_in: 0,
                error: "invalid_client".into(),
            });
        }

        match oauth.exchange_authorization_code(&token_req).await {
            Ok(issued) => Ok(OAuthTokenResponse {
                success: true,
                access_token: issued.access_token,
                refresh_token: issued.refresh_token,
                expires_in: issued.expires_in as i32,
                error: String::new(),
            }),
            Err(e) => Ok(OAuthTokenResponse {
                success: false,
                access_token: String::new(),
                refresh_token: String::new(),
                expires_in: 0,
                error: e.code().into(),
            }),
        }
    }

    pub async fn revoke_oauth_token(
        &self,
        req: OAuthRevokeRequest,
    ) -> Result<OAuthRevokeResponse, ServiceError> {
        self.oauth_service().revoke(&req.token).await;
        Ok(OAuthRevokeResponse { success: true })
    }

    pub async fn get_player_info(
        &self,
        req: PlayerInfoRequest,
    ) -> Result<PlayerInfoResponse, ServiceError> {
        let svc =
            crate::services::user_info::UserInfoService::new(UserRepository::new(self.db.clone()));

        match svc.get_player_info(&req.target_username).await {
            Ok(info) => Ok(PlayerInfoResponse {
                exists: info.exists,
                username: info.username,
                is_banned: info.is_banned,
                has_2fa: info.has_2fa,
                last_ip: info.last_ip,
                last_login: info.last_login,
                failed_attempts: info.failed_attempts,
            }),
            Err(e) => Err(ServiceError::internal(e)),
        }
    }

    pub async fn force_password_change(
        &self,
        req: ForcePasswordChangeRequest,
    ) -> Result<ForcePasswordChangeResponse, ServiceError> {
        let svc =
            crate::services::user_info::UserInfoService::new(UserRepository::new(self.db.clone()));

        match svc.force_password_change(&req.target_username).await {
            Ok(true) => {
                if req.immediate_kick {
                    let cmd = CoreCommand {
                        r#type: CommandType::KickPlayer as i32,
                        target_username: req.target_username,
                        payload: "You must change your password. Please re-login.".into(),
                    };
                    let _ = self.bus.broadcast(cmd).await;
                }
                Ok(ForcePasswordChangeResponse { success: true })
            }
            Ok(false) => Ok(ForcePasswordChangeResponse { success: false }),
            Err(e) => Err(ServiceError::internal(e)),
        }
    }

    pub async fn manage_account(
        &self,
        req: ManageAccountRequest,
    ) -> Result<ManageAccountResponse, ServiceError> {
        let current_session_token = req.session_token.clone();
        let response = crate::services::account::AccountService::new(
            UserRepository::new(self.db.clone()),
            self.settings.clone(),
        )
        .manage(req)
        .await
        .map_err(ServiceError::internal)?;

        if response.success && response.sessions_ended > 0 {
            let payload = if !response.revoked_session_token_sha256.is_empty() {
                serde_json::json!({
                    "action": "account_session_revoked",
                    "only_session_token_sha256": response.revoked_session_token_sha256,
                })
            } else {
                use sha2::Digest;

                let digest = sha2::Sha256::digest(current_session_token.as_bytes());
                let mut session_hash = String::with_capacity(digest.len() * 2);
                for byte in digest {
                    session_hash.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
                    session_hash.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
                }
                serde_json::json!({
                    "action": "account_session_revoked",
                    "exclude_session_token_sha256": session_hash,
                })
            }
            .to_string();
            let command = CoreCommand {
                r#type: CommandType::RequireReauth as i32,
                target_username: response.username.clone(),
                payload,
            };
            if let Err(error) = self.bus.broadcast(command).await {
                tracing::warn!(%error, "Failed to notify other account sessions about revocation");
            }
        }

        Ok(response)
    }
}
