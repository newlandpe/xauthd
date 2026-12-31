use crate::config::Settings;
use crate::db::UserRepository;
use crate::protocol::{ManageAccountRequest, ManageAccountResponse};
use crate::services::session::SessionService;
use std::sync::Arc;

pub struct AccountService {
    repo: UserRepository,
    settings: Arc<Settings>,
}

impl AccountService {
    pub fn new(repo: UserRepository, settings: Arc<Settings>) -> Self {
        Self { repo, settings }
    }

    pub async fn manage(
        &self,
        request: ManageAccountRequest,
    ) -> Result<ManageAccountResponse, String> {
        let session = SessionService::new(self.repo.clone(), self.settings.clone())
            .validate(&request.session_token, &request.ip_address)
            .await;
        if !session.is_valid {
            return Ok(ManageAccountResponse {
                code: "invalid_session".into(),
                ..Default::default()
            });
        }

        let Some(user) = self
            .repo
            .get_user_by_name(&session.username)
            .await
            .map_err(|_| "Database error".to_owned())?
        else {
            return Ok(ManageAccountResponse {
                code: "invalid_session".into(),
                ..Default::default()
            });
        };

        let has_2fa = user.totp_secret.is_some();
        let mut response = ManageAccountResponse {
            username: user.username.clone(),
            has_2fa,
            ..Default::default()
        };

        match request.action.as_str() {
            "status" => {
                response.success = true;
                response.code = "ok".into();
            }
            "change_password" => {
                if request.new_password.is_empty() {
                    response.code = "password_empty".into();
                    return Ok(response);
                }
                if let Some(code) = self
                    .verify_current_password(&user, &request.current_password)
                    .await?
                {
                    response.code = code.into();
                    return Ok(response);
                }
                if has_2fa && !self.verify_totp_for_user(&user, &request.totp_code).await? {
                    response.code = "invalid_totp".into();
                    return Ok(response);
                }
                if request.current_password == request.new_password {
                    response.code = "password_unchanged".into();
                    return Ok(response);
                }
                let hash = crate::services::hash::hash_password(
                    &request.new_password,
                    &self.settings.password_hashing,
                )?;
                response.sessions_ended = self
                    .repo
                    .update_password_except_session(user.id, &hash, &request.session_token)
                    .await
                    .map_err(|_| "Database error".to_owned())?;
                response.success = true;
                response.code = "ok".into();
            }
            "begin_totp_setup" => {
                if has_2fa {
                    response.code = "totp_already_enabled".into();
                    return Ok(response);
                }
                if let Some(code) = self
                    .verify_current_password(&user, &request.current_password)
                    .await?
                {
                    response.code = code.into();
                    return Ok(response);
                }
                let secret = totp_rs::Secret::generate();
                let secret_base32 = secret.to_base32();
                let totp = totp_rs::Builder::new()
                    .with_algorithm(totp_rs::Algorithm::SHA1)
                    .with_digits(6)
                    .with_skew(1)
                    .with_step_duration(30)
                    .with_secret(secret.as_bytes())
                    .build()
                    .map_err(|_| "TOTP setup failed".to_owned())?;
                response.success = true;
                response.code = "ok".into();
                response.totp_secret = secret_base32.clone();
                response.otpauth_uri = format!(
                    "otpauth://totp/xauthd:{}?secret={}&issuer=xauthd",
                    urlencoding::encode(&user.username),
                    secret_base32
                );
                let _ = totp;
            }
            "confirm_totp_setup" => {
                if has_2fa {
                    response.code = "totp_already_enabled".into();
                    return Ok(response);
                }
                if let Some(code) = self
                    .verify_current_password(&user, &request.current_password)
                    .await?
                {
                    response.code = code.into();
                    return Ok(response);
                }
                if !Self::verify_totp(&request.totp_secret, &request.totp_code) {
                    response.code = "invalid_totp".into();
                    return Ok(response);
                }
                self.repo
                    .replace_totp_secret(user.id, Some(&request.totp_secret))
                    .await
                    .map_err(|_| "Database error".to_owned())?;
                response.success = true;
                response.code = "ok".into();
                response.has_2fa = true;
            }
            "disable_totp" => {
                let Some(secret) = user.totp_secret.as_deref() else {
                    response.code = "totp_not_enabled".into();
                    return Ok(response);
                };
                if let Some(code) = self
                    .verify_current_password(&user, &request.current_password)
                    .await?
                {
                    response.code = code.into();
                    return Ok(response);
                }
                if !Self::verify_totp(secret, &request.totp_code) {
                    response.code = "invalid_totp".into();
                    return Ok(response);
                }
                self.repo
                    .replace_totp_secret(user.id, None)
                    .await
                    .map_err(|_| "Database error".to_owned())?;
                response.success = true;
                response.code = "ok".into();
                response.has_2fa = false;
            }
            "end_other_sessions" => {
                if let Some(code) = self
                    .verify_current_password(&user, &request.current_password)
                    .await?
                {
                    response.code = code.into();
                    return Ok(response);
                }
                if has_2fa && !self.verify_totp_for_user(&user, &request.totp_code).await? {
                    response.code = "invalid_totp".into();
                    return Ok(response);
                }
                response.sessions_ended = self
                    .repo
                    .delete_other_sessions(user.id, &request.session_token)
                    .await
                    .map_err(|_| "Database error".to_owned())?;
                response.success = true;
                response.code = "ok".into();
            }
            _ => response.code = "invalid_action".into(),
        }

        Ok(response)
    }

    async fn verify_current_password(
        &self,
        user: &crate::db::entities::users::Model,
        password: &str,
    ) -> Result<Option<&'static str>, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let reset_after = self.settings.security.failed_attempts_reset_interval;
        let reset = user
            .last_failed_attempt
            .is_some_and(|last| now.saturating_sub(last) > reset_after);
        let failed_attempts = if reset { 0 } else { user.failed_attempts };

        if failed_attempts >= self.settings.security.max_failed_attempts {
            return Ok(Some("account_locked"));
        }
        if !crate::services::hash::verify_password(password, &user.password_hash) {
            self.repo
                .increment_failed_attempts(user.id)
                .await
                .map_err(|_| "Database error".to_owned())?;
            return Ok(Some("invalid_password"));
        }
        self.repo
            .reset_failed_attempts(user.id)
            .await
            .map_err(|_| "Database error".to_owned())?;
        Ok(None)
    }

    async fn verify_totp_for_user(
        &self,
        user: &crate::db::entities::users::Model,
        code: &str,
    ) -> Result<bool, String> {
        let valid = user
            .totp_secret
            .as_deref()
            .is_some_and(|secret| Self::verify_totp(secret, code));
        if !valid {
            self.repo
                .increment_failed_attempts(user.id)
                .await
                .map_err(|_| "Database error".to_owned())?;
        }
        Ok(valid)
    }

    fn verify_totp(secret_base32: &str, code: &str) -> bool {
        let Ok(secret) = totp_rs::Secret::try_from_base32(secret_base32.to_owned()) else {
            return false;
        };
        let Ok(totp) = totp_rs::Builder::new()
            .with_algorithm(totp_rs::Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret.as_bytes())
            .build()
        else {
            return false;
        };
        totp.check_current(code.trim()).is_some()
    }
}
