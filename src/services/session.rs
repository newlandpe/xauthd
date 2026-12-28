use crate::config::{SessionIpCheckMode, Settings};
use crate::db::UserRepository;
use std::net::IpAddr;
use std::sync::Arc;

pub struct SessionService {
    repo: UserRepository,
    settings: Arc<Settings>,
}

pub struct SessionValidation {
    pub is_valid: bool,
    pub username: String,
    pub expires_at: i64,
}

fn invalid_session() -> SessionValidation {
    SessionValidation {
        is_valid: false,
        username: String::new(),
        expires_at: 0,
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

fn ip_matches(session_ip: &str, request_ip: &str, mode: &SessionIpCheckMode) -> bool {
    if *mode == SessionIpCheckMode::Off {
        return true;
    }

    let session_trimmed = session_ip.trim();
    let request_trimmed = request_ip.trim();
    if session_trimmed.is_empty() || request_trimmed.is_empty() {
        return false;
    }

    let Ok(s_addr) = session_trimmed.parse::<IpAddr>() else {
        return *mode == SessionIpCheckMode::Strict && session_trimmed == request_trimmed;
    };
    let Ok(r_addr) = request_trimmed.parse::<IpAddr>() else {
        return false;
    };

    let s_norm = normalize_ip(s_addr);
    let r_norm = normalize_ip(r_addr);

    match mode {
        SessionIpCheckMode::Strict => s_norm == r_norm,
        SessionIpCheckMode::Subnet => match (s_norm, r_norm) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
            (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..8] == b.octets()[..8],
            _ => false,
        },
        SessionIpCheckMode::Off => true,
    }
}

impl SessionService {
    pub fn new(repo: UserRepository, settings: Arc<Settings>) -> Self {
        Self { repo, settings }
    }

    pub async fn validate(&self, token: &str, ip_address: &str) -> SessionValidation {
        let Ok(Some(session)) = self.repo.get_session(token).await else {
            return invalid_session();
        };

        self.validate_record(&session, ip_address).await
    }

    pub(crate) async fn validate_record(
        &self,
        session: &crate::db::entities::sessions::Model,
        ip_address: &str,
    ) -> SessionValidation {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        if session.expires_at <= now {
            return invalid_session();
        }

        if !ip_matches(
            &session.ip_address,
            ip_address,
            &self.settings.security.session_ip_check,
        ) {
            return invalid_session();
        }

        let claims = match crate::services::jwt::validate_jwt(
            &session.session_token,
            &self.settings.jwt.secret,
        ) {
            Ok(claims) => claims,
            Err(_) => return invalid_session(),
        };

        let Ok(Some(user)) = self.repo.get_user_by_id(session.user_id).await else {
            return invalid_session();
        };

        if user.is_banned
            || user.must_change_password
            || !user.username.eq_ignore_ascii_case(&claims.sub)
        {
            return invalid_session();
        }

        SessionValidation {
            is_valid: true,
            username: claims.sub,
            expires_at: session.expires_at,
        }
    }

    pub async fn end(&self, token: &str) {
        self.repo.delete_session(token).await.ok();
    }
}
