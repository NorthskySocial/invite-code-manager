extern crate argon2;

use axum::{
    Router,
    routing::{get, post},
};
use dotenvy::dotenv;
use invite_code_manager::access::AccessConfig;
use invite_code_manager::apis::{
    add_admin_handler, code_usage_handler, create_invite_codes_handler,
    disable_invite_codes_handler, generate_otp_handler, get_invite_codes_handler,
    healthcheck_handler, issue_invite_code_handler, list_admins_handler, login_user, logout_user,
    remove_admin_handler, revoke_invite_codes_handler, validate_otp_handler, verify_otp_handler,
};
use invite_code_manager::config::Config;
use invite_code_manager::state::AppState;
use invite_code_manager::{DbConn, cli};
use std::env;
use std::net::SocketAddr;
use time::Duration;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tower_sessions::cookie::SameSite;
use tower_sessions::{Expiry, MemoryStore, SessionManagerLayer};
use tracing::{Level, info_span};
use tracing_subscriber::EnvFilter;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

#[derive(OpenApi)]
#[openapi(
    paths(
        invite_code_manager::apis::health::healthcheck_handler,
        invite_code_manager::apis::login::login_user,
        invite_code_manager::apis::login::logout_user,
        invite_code_manager::apis::add_admin::add_admin_handler,
        invite_code_manager::apis::list_admins::list_admins_handler,
        invite_code_manager::apis::remove_admin::remove_admin_handler,
        invite_code_manager::apis::generate_otp::generate_otp_handler,
        invite_code_manager::apis::verify_otp::verify_otp_handler,
        invite_code_manager::apis::validate_otp::validate_otp_handler,
        invite_code_manager::apis::create_invite_codes::create_invite_codes_handler,
        invite_code_manager::apis::issue_invite_code::issue_invite_code_handler,
        invite_code_manager::apis::get_invite_codes::get_invite_codes_handler,
        invite_code_manager::apis::disable_invite_codes::disable_invite_codes_handler,
        invite_code_manager::apis::revoke_invite_codes::revoke_invite_codes_handler,
        invite_code_manager::apis::code_usage::code_usage_handler,
    ),
    components(
        schemas(
            invite_code_manager::LoginUser,
            invite_code_manager::user::InviteCodeAdminData,
            invite_code_manager::user::InviteCodeAdminSummary,
            invite_code_manager::user::VerifyOTPSchema,
            invite_code_manager::user::CreateInviteCodeSchema,
            invite_code_manager::user::IssueInviteCodeSchema,
            invite_code_manager::user::IssueInviteCodeResponse,
            invite_code_manager::user::DisableInviteCodeSchema,
            invite_code_manager::apis::Code,
            invite_code_manager::apis::Use,
            invite_code_manager::apis::InviteCodes,
            invite_code_manager::apis::code_usage::CodeUsage,
            invite_code_manager::apis::code_usage::CodeUsageResponse,
            invite_code_manager::apis::code_usage::Redemption,
            invite_code_manager::apis::add_admin::AddAdminRequest,
            invite_code_manager::apis::add_admin::AddAdminResponse,
            invite_code_manager::apis::list_admins::ListAdminsResponse,
            invite_code_manager::apis::remove_admin::RemoveAdminRequest,
            invite_code_manager::apis::remove_admin::RemoveAdminResponse,
            invite_code_manager::apis::generate_otp::GenerateOTPResponse,
            invite_code_manager::apis::verify_otp::VerifyOTPResponse,
            invite_code_manager::apis::validate_otp::ValidateOTPResponse,
        )
    ),
    modifiers(&SecurityAddon)
)]
struct ApiDoc;

struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.as_mut().unwrap();
        components.add_security_scheme(
            "session_cookie",
            utoipa::openapi::security::SecurityScheme::ApiKey(
                utoipa::openapi::security::ApiKey::Cookie(
                    utoipa::openapi::security::ApiKeyValue::new("invite_manager_session"),
                ),
            ),
        );
        components.add_security_scheme(
            "cloudflare_access",
            utoipa::openapi::security::SecurityScheme::ApiKey(
                utoipa::openapi::security::ApiKey::Header(
                    utoipa::openapi::security::ApiKeyValue::new("Cf-Access-Jwt-Assertion"),
                ),
            ),
        )
    }
}

#[tokio::main]
async fn main() {
    dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    // Get Environment Variables
    let pds_admin_password =
        env::var("PDS_ADMIN_PASSWORD").expect("env variable PDS_ADMIN_PASSWORD should be set");
    let pds_endpoint = env::var("PDS_ENDPOINT").expect("env variable PDS_ENDPOINT should be set");
    let database_url = env::var("DATABASE_URL").expect("env variable DATABASE_URL should be set");
    let db_min_idle = env::var("DB_MIN_IDLE")
        .unwrap_or(1.to_string())
        .parse::<usize>()
        .unwrap();
    let server_port = env::var("SERVER_PORT")
        .unwrap_or("9090".to_string())
        .parse::<u16>()
        .expect("SERVER_PORT must be a valid u16");
    let session_secret = env::var("SESSION_SECRET")
        .expect("env variable SESSION_SECRET should be set and at least 64 characters");
    if session_secret.len() < 64 {
        panic!("SESSION_SECRET must be at least 64 characters");
    }
    let session_cookie_secure = env::var("SESSION_COOKIE_SECURE")
        .unwrap_or_else(|_| "true".to_string())
        .eq_ignore_ascii_case("true");

    let db_manager = deadpool_diesel::sqlite::Manager::new(
        database_url.clone(),
        deadpool_diesel::Runtime::Tokio1,
    );
    let db_pool_obj = deadpool_diesel::sqlite::Pool::builder(db_manager)
        .max_size(db_min_idle)
        .build()
        .unwrap();
    let db_pool = DbConn(db_pool_obj);

    // Check for CLI commands (if none are provided, start the server instead)
    let args: Vec<String> = env::args().collect();
    if args.len() > 1 {
        match args[1].as_str() {
            "create-user" => {
                let conn_obj = db_pool.0.get().await.expect("Failed to get DB connection");
                conn_obj
                    .interact(|conn| {
                        if let Err(e) = cli::create_user(conn) {
                            tracing::error!("Error creating user: {}", e);
                        }
                    })
                    .await
                    .expect("Interact error");
                return;
            }
            "list-users" => {
                let conn_obj = db_pool.0.get().await.expect("Failed to get DB connection");
                conn_obj
                    .interact(|conn| {
                        if let Err(e) = cli::list_users(conn) {
                            tracing::error!("Error listing users: {}", e);
                        }
                    })
                    .await
                    .expect("Interact error");
                return;
            }
            _ => {
                tracing::info!("Unknown command: {}", args[1]);
            }
        }
    }

    // Cloudflare Access, for machine callers. Both variables are required
    // together: configuring one without the other would leave the endpoint
    // half-wired, so it stays disabled until both are present.
    let access = match (
        env::var("CF_ACCESS_TEAM_DOMAIN")
            .ok()
            .filter(|v| !v.is_empty()),
        env::var("CF_ACCESS_AUD").ok().filter(|v| !v.is_empty()),
    ) {
        (Some(team_domain), Some(aud)) => {
            let allowed: Vec<String> = env::var("CF_ACCESS_ALLOWED_SERVICE_TOKENS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            tracing::info!(
                "[Invite Code Manager] Cloudflare Access enabled for {} ({} service token(s) allowlisted)",
                team_domain,
                allowed.len()
            );
            Some(AccessConfig::new(team_domain, aud, allowed))
        }
        _ => {
            tracing::warn!(
                "[Invite Code Manager] CF_ACCESS_TEAM_DOMAIN/CF_ACCESS_AUD unset — \
                 /invite-codes/issue will refuse all requests"
            );
            None
        }
    };

    // Setup Config
    let config = Config {
        pds_admin_password,
        pds_endpoint,
        access,
    };

    // Start Http Server
    tracing::info!(
        "[Invite Code Manager] Starting server on port {}",
        server_port
    );

    let allowed_origin = env::var("ALLOWED_ORIGIN").unwrap_or_else(|_| "*".to_string());
    let cors = if allowed_origin == "*" {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any)
    } else {
        let origin: axum::http::HeaderValue = allowed_origin.parse().unwrap();
        CorsLayer::new()
            .allow_origin(origin)
            .allow_methods(Any)
            .allow_headers(Any)
    };

    let session_store = MemoryStore::default();
    let session_layer = SessionManagerLayer::new(session_store)
        .with_expiry(Expiry::OnInactivity(Duration::hours(8)))
        .with_always_save(true)
        .with_http_only(true)
        .with_same_site(SameSite::Strict)
        .with_secure(session_cookie_secure)
        .with_signed(tower_sessions::cookie::Key::from(session_secret.as_bytes()));

    let app_state = AppState {
        db_pool: db_pool.clone(),
        config: config.clone(),
    };

    let app = Router::new()
        .route("/health", get(healthcheck_handler))
        .route("/auth/login", post(login_user))
        .route("/auth/logout", post(logout_user))
        .route(
            "/admins",
            get(list_admins_handler)
                .post(add_admin_handler)
                .delete(remove_admin_handler),
        )
        .route("/auth/otp/generate", post(generate_otp_handler))
        .route("/auth/otp/verify", post(verify_otp_handler))
        .route("/auth/otp/validate", post(validate_otp_handler))
        .route("/create-invite-codes", post(create_invite_codes_handler))
        .route("/invite-codes/issue", post(issue_invite_code_handler))
        .route("/invite-codes", get(get_invite_codes_handler))
        .route("/disable-invite-codes", post(disable_invite_codes_handler))
        // Machine-facing counterpart, authenticated by Cloudflare Access rather
        // than the browser session, exactly as /invite-codes/issue is to
        // /create-invite-codes.
        .route("/invite-codes/disable", post(revoke_invite_codes_handler))
        // Machine-facing and read-only: GET /invite-codes without the handles
        // and email addresses.
        .route("/invite-codes/usage", get(code_usage_handler))
        .with_state(app_state)
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()));

    let app = app.layer(session_layer).layer(cors).layer(
        TraceLayer::new_for_http()
            .make_span_with(|request: &axum::http::Request<_>| {
                info_span!(
                    "http_request",
                    method = %request.method(),
                    uri = %request.uri(),
                )
            })
            .on_response(DefaultOnResponse::new().level(Level::INFO)),
    );

    let addr = SocketAddr::from(([0, 0, 0, 0], server_port));
    tracing::info!("listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
