//! The session cookie and the signed double-submit CSRF cookie.

use axum::http::{HeaderMap, HeaderValue, header};
use cookie::{Cookie, SameSite};
use hiteles::crypto::random_hex;
use hiteles::flow::session::SessionHandle;
use time::OffsetDateTime;

use crate::{Hiteles, SessionBackend};

const CSRF_PURPOSE: &str = "hiteles-axum.csrf";

/// A CSRF token for a form or script, with the cookie that backs it.
#[derive(Debug, Clone)]
pub struct CsrfToken {
    /// Put this in the `csrfToken` field or the `x-csrf-token` header.
    pub token: String,
    /// `Set-Cookie` value to add to the response, when the client had no valid one.
    pub set_cookie: Option<HeaderValue>,
}

impl<A: SessionBackend> Hiteles<A> {
    // `__Host-` makes browsers refuse a cookie with a `Domain` attribute, so a
    // sibling subdomain cannot plant a session cookie (session fixation). It
    // requires `Secure`, `Path=/` and no `Domain`, which `cookie()` always sets.
    pub(crate) fn session_cookie_key(&self) -> String {
        if self.settings.secure_cookies {
            format!("__Host-{}", self.settings.session_cookie)
        } else {
            self.settings.session_cookie.clone()
        }
    }

    // `__Host-` also stops subdomains from planting a CSRF cookie.
    fn csrf_cookie_key(&self) -> String {
        if self.settings.secure_cookies {
            format!("__Host-{}", self.settings.csrf_cookie)
        } else {
            self.settings.csrf_cookie.clone()
        }
    }

    fn cookie(&self, name: String, value: String) -> Cookie<'static> {
        Cookie::build((name, value))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(self.settings.secure_cookies)
            .build()
    }

    /// The session token the client sent, if any.
    pub(crate) fn session_token(&self, headers: &HeaderMap) -> Option<String> {
        read(headers, &self.session_cookie_key())
    }

    pub(crate) fn session_set_cookie(&self, handle: &SessionHandle) -> HeaderValue {
        let mut cookie = self.cookie(self.session_cookie_key(), handle.client_token().into());
        cookie.set_expires(handle.expires());
        header_value(&cookie)
    }

    pub(crate) fn session_removal_cookie(&self) -> HeaderValue {
        let mut cookie = self.cookie(self.session_cookie_key(), String::new());
        cookie.set_max_age(time::Duration::ZERO);
        cookie.set_expires(OffsetDateTime::UNIX_EPOCH);
        header_value(&cookie)
    }

    /// Whether these response headers already set or clear the session cookie.
    pub(crate) fn sets_session_cookie(&self, headers: &HeaderMap) -> bool {
        let prefix = format!("{}=", self.session_cookie_key());
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|v| v.as_bytes().starts_with(prefix.as_bytes()))
    }

    /// The token in the CSRF cookie, only if this server signed it.
    pub(crate) fn trusted_csrf_token(&self, headers: &HeaderMap) -> Option<String> {
        let value = read(headers, &self.csrf_cookie_key())?;
        let (token, signature) = value.split_once('|')?;
        self.auth
            .config()
            .verify_signature(CSRF_PURPOSE, token, signature)
            .then(|| token.to_owned())
    }

    /// The client's CSRF token, minting one (and its cookie) if needed. Use it
    /// when rendering your own forms.
    pub fn csrf_token(&self, request_headers: &HeaderMap) -> CsrfToken {
        if let Some(token) = self.trusted_csrf_token(request_headers) {
            return CsrfToken {
                token,
                set_cookie: None,
            };
        }
        let token = random_hex(32);
        let signature = self.auth.config().sign(CSRF_PURPOSE, &token);
        let cookie = self.cookie(self.csrf_cookie_key(), format!("{token}|{signature}"));
        CsrfToken {
            token,
            set_cookie: Some(header_value(&cookie)),
        }
    }
}

/// The value of cookie `name`, only if the request carries it exactly once.
///
/// A browser never sends two cookies of one name with different values unless
/// they were set with different `Path` or `Domain` attributes, which is how a
/// planted cookie is made to win. Picking one of them would hand control to
/// whoever planted it, so an ambiguous cookie counts as absent.
fn read(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .filter(|c| c.name() == name && !c.value().is_empty())
        .map(|c| c.value().to_owned());
    let first = found.next()?;
    found.all(|other| other == first).then_some(first)
}

// Names come from settings and values are hex or base64url. A name that is not
// a valid cookie token would make this panic, so keep custom names to token chars.
fn header_value(cookie: &Cookie<'_>) -> HeaderValue {
    HeaderValue::from_str(&cookie.to_string()).expect("cookie is a valid header value")
}
