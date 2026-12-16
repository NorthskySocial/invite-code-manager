use crate::apis::{Code, fetch_all_invite_codes};
use crate::config::Config;
use crate::error::AppError;
use crate::user::AccessClient;
use axum::{Json, extract::State, http::header, response::IntoResponse};
use serde::Serialize;
use utoipa::ToSchema;

/// One redemption of a code. The account's DID only: handles and email
/// addresses are deliberately left out.
#[derive(Serialize, Debug, PartialEq, ToSchema)]
pub struct Redemption {
    #[serde(rename = "usedBy")]
    pub used_by: String,
    #[serde(rename = "usedAt")]
    pub used_at: String,
}

#[derive(Serialize, Debug, PartialEq, ToSchema)]
pub struct CodeUsage {
    pub code: String,
    /// The PDS's own figure: uses the code was created with, not uses left.
    pub available: i32,
    pub disabled: bool,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    /// Empty when the code has never been redeemed.
    pub uses: Vec<Redemption>,
}

#[derive(Serialize, Debug, ToSchema)]
pub struct CodeUsageResponse {
    pub codes: Vec<CodeUsage>,
}

impl From<Code> for CodeUsage {
    fn from(code: Code) -> Self {
        Self {
            code: code.code,
            available: code.available,
            disabled: code.disabled,
            created_at: code.created_at,
            uses: code
                .uses
                .into_iter()
                .map(|u| Redemption {
                    used_by: u.used_by,
                    used_at: u.used_at,
                })
                .collect(),
        }
    }
}

/// Which invite codes have been used, and by which account, for a caller
/// authenticated by Cloudflare Access.
///
/// `GET /invite-codes` has the same data but authenticates with the browser
/// session cookie, so a service cannot call it. It also looks up every
/// account's handle and email address, which a service deciding whether a code
/// is unused has no need to receive.
///
/// The vetting tool needs this to find unused codes issued to applicants who
/// never proved they own the account that was vetted, and to check again that
/// a code is still unused right before disabling it.
#[tracing::instrument(skip(config, client), fields(caller = %client.0.subject()))]
#[utoipa::path(
    get,
    path = "/invite-codes/usage",
    responses(
        (status = 200, description = "Every invite code and its redemptions", body = CodeUsageResponse),
        (status = 401, description = "Not authenticated by Cloudflare Access"),
        (status = 502, description = "PDS error")
    ),
    security(
        ("cloudflare_access" = [])
    )
)]
pub async fn code_usage_handler(
    State(config): State<Config>,
    client: AccessClient,
) -> Result<impl IntoResponse, AppError> {
    let usage = code_usage(&config).await?;

    // The codes themselves are credentials, so only the count is logged.
    tracing::info!(
        caller = %client.0.subject(),
        codes = usage.codes.len(),
        "listed invite code usage"
    );

    Ok(([(header::CACHE_CONTROL, "no-store")], Json(usage)))
}

async fn code_usage(config: &Config) -> Result<CodeUsageResponse, AppError> {
    let codes = fetch_all_invite_codes(&reqwest::Client::new(), config).await?;

    Ok(CodeUsageResponse {
        codes: codes.into_iter().map(CodeUsage::from).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;
    use crate::{DbConn, GET_INVITE_CODES};
    use axum::{
        Router,
        body::Body,
        extract::Query,
        http::{Request, StatusCode},
        routing::get,
    };
    use std::collections::HashMap;
    use tower::ServiceExt;

    fn config(pds_endpoint: String, access: Option<crate::access::AccessConfig>) -> Config {
        Config {
            pds_admin_password: "pds_password".to_string(),
            pds_endpoint,
            access,
        }
    }

    fn app(access: Option<crate::access::AccessConfig>) -> Router {
        let manager = deadpool_diesel::sqlite::Manager::new(
            "file:code_usage_test?mode=memory&cache=shared",
            deadpool_diesel::Runtime::Tokio1,
        );
        let pool = deadpool_diesel::sqlite::Pool::builder(manager)
            .build()
            .expect("Failed to create test pool");

        Router::new()
            .route("/invite-codes/usage", get(code_usage_handler))
            .with_state(AppState {
                db_pool: DbConn(pool),
                config: config("http://localhost".to_string(), access),
            })
    }

    fn access_config() -> crate::access::AccessConfig {
        crate::access::AccessConfig::new(
            "https://team.cloudflareaccess.com".to_string(),
            "aud-tag".to_string(),
            vec![],
        )
    }

    fn request(assertion: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().uri("/invite-codes/usage");
        if let Some(value) = assertion {
            builder = builder.header("cf-access-jwt-assertion", value);
        }
        builder.body(Body::empty()).unwrap()
    }

    /// Serves `router` as the PDS. Only `GET_INVITE_CODES` is ever mocked, so a
    /// lookup of account details would fail the test.
    async fn mock_pds(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    fn pds_code(code: String, uses: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "code": code,
            "available": 1,
            "disabled": false,
            "forAccount": "admin",
            "createdBy": "admin",
            "createdAt": "2026-08-19T00:00:00.000Z",
            "uses": uses
        })
    }

    #[tokio::test]
    async fn rejects_a_request_without_an_access_assertion() {
        let resp = app(Some(access_config()))
            .oneshot(request(None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_a_forged_access_assertion() {
        let resp = app(Some(access_config()))
            .oneshot(request(Some("totally.made.up")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn refuses_every_request_when_access_is_not_configured() {
        let resp = app(None).oneshot(request(Some("anything"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn reports_redemptions_by_did_without_personal_details() {
        let pds = mock_pds(Router::new().route(
            GET_INVITE_CODES,
            get(|| async {
                Json(serde_json::json!({ "codes": [
                    pds_code("unused".to_string(), serde_json::json!([])),
                    pds_code("used".to_string(), serde_json::json!([
                        { "usedBy": "did:plc:claimer", "usedAt": "2026-08-19T01:00:00.000Z" }
                    ])),
                ]}))
            }),
        ))
        .await;

        let usage = code_usage(&config(pds, None)).await.unwrap();

        // The whole body, so a field added later has to be a decision.
        assert_eq!(
            serde_json::to_value(&usage).unwrap(),
            serde_json::json!({ "codes": [
                {
                    "code": "unused", "available": 1, "disabled": false,
                    "createdAt": "2026-08-19T00:00:00.000Z", "uses": []
                },
                {
                    "code": "used", "available": 1, "disabled": false,
                    "createdAt": "2026-08-19T00:00:00.000Z",
                    "uses": [{ "usedBy": "did:plc:claimer", "usedAt": "2026-08-19T01:00:00.000Z" }]
                }
            ]})
        );
    }

    #[tokio::test]
    async fn follows_the_cursor_past_the_first_page() {
        // A code missing from the list would read as "not on the PDS", so a
        // short read matters more here than on the admin screen.
        let pds = mock_pds(Router::new().route(
            GET_INVITE_CODES,
            get(|Query(query): Query<HashMap<String, String>>| async move {
                let (range, cursor) = match query.get("cursor").map(String::as_str) {
                    None => (0..500, Some("page-2")),
                    Some("page-2") => (500..503, None),
                    Some(other) => panic!("unexpected cursor {other}"),
                };
                let codes: Vec<_> = range
                    .map(|i| pds_code(format!("code-{i}"), serde_json::json!([])))
                    .collect();
                Json(serde_json::json!({ "cursor": cursor, "codes": codes }))
            }),
        ))
        .await;

        let usage = code_usage(&config(pds, None)).await.unwrap();

        assert_eq!(usage.codes.len(), 503);
        assert_eq!(usage.codes[502].code, "code-502");
    }

    #[tokio::test]
    async fn fails_rather_than_returning_a_partial_list() {
        let pds = mock_pds(Router::new().route(
            GET_INVITE_CODES,
            get(|Query(query): Query<HashMap<String, String>>| async move {
                if query.contains_key("cursor") {
                    return Err(StatusCode::INTERNAL_SERVER_ERROR);
                }
                let codes: Vec<_> = (0..500)
                    .map(|i| pds_code(format!("code-{i}"), serde_json::json!([])))
                    .collect();
                Ok(Json(
                    serde_json::json!({ "cursor": "page-2", "codes": codes }),
                ))
            }),
        ))
        .await;

        assert!(matches!(
            code_usage(&config(pds, None)).await,
            Err(AppError::PdsError(_))
        ));
    }
}
