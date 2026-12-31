# xauthd NDJSON-RPC Protocol Specification

`xauthd` communicates with game server plugins over a single persistent TCP (or TLS) connection using **NDJSON-RPC**: one UTF-8 JSON object per newline (`\n`).

Default listen address: `0.0.0.0:50052` (`network.rpc_address` in `xauthd.toml`).

## Framing & Message Types

### Client -> Server

1. **RPC request**
   ```json
   {"id": 1, "method": "ProcessAuthStep", "params": { ... }}
   ```
2. **Plugin event**
   ```json
   {"event": {"server_id": "pmmp-1", "type": 0, "username": "", "ip_address": "", "payload": ""}}
   ```

### Server -> Client

1. **RPC result**
   ```json
   {"id": 1, "result": { ... }}
   ```
2. **RPC error**
   ```json
   {"id": 1, "error": {"code": 16, "message": "Invalid flow token"}}
   ```
3. **Pushed command**
   ```json
   {"command": {"type": 0, "target_username": "Player", "payload": "Reason"}}
   ```

## Error Codes

| Code | Meaning |
| ---: | --- |
| `3` | `INVALID_ARGUMENT` (malformed params) |
| `4` | `DEADLINE_EXCEEDED` |
| `12` | `UNIMPLEMENTED` (unknown RPC method) |
| `13` | `INTERNAL` |
| `14` | `UNAVAILABLE` |
| `16` | `UNAUTHENTICATED` |

## RPC Methods

| Method | Request fields | Response fields |
| --- | --- | --- |
| `ProcessAuthStep` | `username`, `ip_address`, `server_id`, `step_type`, `input_data`, `flow_token` | `success`, `message`, `next_action`, `session_token`, `flow_token`, `action_payload`, `error_code` |
| `ValidateSession` | `session_token`, `ip_address` | `is_valid`, `username`, `expires_at` |
| `EndSession` | `username`, `session_token` | `success` |
| `GetPlayerInfo` | `target_username`, `requestor_id` | `exists`, `username`, `is_banned`, `has_2fa`, `last_ip`, `last_login`, `failed_attempts` |
| `ForcePasswordChange` | `target_username`, `immediate_kick` | `success` |
| `ManageAccount` | `action`, `session_token`, `ip_address`, `session_id`, `current_password`, `new_password`, `totp_code`, `totp_secret`, `end_other_sessions` (optional; defaults to `true`) | `success`, `code`, `username`, `has_2fa`, `totp_secret`, `otpauth_uri`, `sessions_ended`, `sessions`, `revoked_session_token_sha256` |
| `GenerateOAuthToken` | `client_id`, `client_secret`, `code`, `redirect_uri` | `success`, `access_token`, `refresh_token`, `expires_in`, `error` |
| `RevokeOAuthToken` | `token`, `client_id` | `success` |

### `AuthErrorCode` values (`AuthStepResponse.error_code`)

| Value | Name |
| ---: | --- |
| `0` | `AUTH_ERROR_NONE` |
| `1` | `AUTH_ERROR_INVALID_PASSWORD` |
| `2` | `AUTH_ERROR_USER_ALREADY_EXISTS` |
| `3` | `AUTH_ERROR_INVALID_TOTP` |
| `4` | `AUTH_ERROR_ACCOUNT_LOCKED` |
| `5` | `AUTH_ERROR_RATE_LIMITED_IP` |
| `6` | `AUTH_ERROR_RATE_LIMITED_USERNAME` |
| `7` | `AUTH_ERROR_INVALID_STEP` |

## Plugin Events (`PluginEvent.type`)

| Value | Name | Description |
| ---: | --- | --- |
| `0` | `SERVER_START` | Registers `server_id` for pushed commands on the current socket. |
| `1` | `SERVER_STOP` | Unregisters `server_id`. |
| `2` | `PLAYER_JOIN` | Player connected to the game server. |
| `3` | `PLAYER_QUIT` | Player disconnected from the game server. |
| `4` | `STATE_UPDATE` | Optional player state update. |
| `5` | `SCOPE_DATA_RESPONSE` | Reply to `FETCH_SCOPES` with JSON payload `{"request_id": "...", "data": { ... }}`. |

## Core Commands (`CoreCommand.type`)

| Value | Name | Description |
| ---: | --- | --- |
| `0` | `KICK_PLAYER` | Kick `target_username` with reason in `payload`. |
| `1` | `SEND_MESSAGE` | Send chat message in `payload` to `target_username`. |
| `2` | `FORCE_STATE_SYNC` | Request state synchronization for `target_username`. |
| `3` | `REQUIRE_REAUTH` | Deauthenticate `target_username` and restart the auth flow. |
| `4` | `FETCH_SCOPES` | Request custom OAuth2 scopes (`{"request_id": "...", "scopes": [...]}`). |

When resolving custom scopes (`GET /user`), `xauthd` broadcasts `FETCH_SCOPES` to all registered servers and completes on the first non-empty `SCOPE_DATA_RESPONSE` matching `request_id` (3-second timeout). Game servers should omit `SCOPE_DATA_RESPONSE` if they resolved no requested scopes so they do not override another server's answer.
