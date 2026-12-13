//! The session cookie and the signed double-submit CSRF cookie.

use axum::http::{HeaderMap, HeaderValue, header};
use cookie::{Cookie, SameSite};
use hiteles::crypto::random_hex;
use hiteles::flow::session::SessionHandle;
use time::OffsetDateTime;

use crate::{Hiteles, SessionBackend};

const CSRF_PURPOSE: &str = "hiteles-axum.csrf";
const LINK_PURPOSE: &str = "hiteles-axum.link-binding";
/// Links a browser may have in flight at once (typo, resend, second account).
const MAX_BOUND_LINKS: usize = 4;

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

    fn link_cookie_key(&self) -> String {
        if self.settings.secure_cookies {
            format!("__Host-{}", self.settings.link_cookie)
        } else {
            self.settings.link_cookie.clone()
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

    /// What the CSRF token of this request must be tied to: the session the
    /// request carries, or nothing for an anonymous one. A pair minted for one
    /// session is no good for another, for none, or after signing in or out.
    fn csrf_binding(&self, headers: &HeaderMap) -> String {
        self.session_token(headers)
            .and_then(|token| self.auth.session_binding(&token))
            .unwrap_or_default()
    }

    fn csrf_message(token: &str, binding: &str) -> String {
        format!("{token}\0{binding}")
    }

    /// The token in the CSRF cookie, only if this server signed it for the
    /// session this request carries.
    pub(crate) fn trusted_csrf_token(&self, headers: &HeaderMap) -> Option<String> {
        let value = read(headers, &self.csrf_cookie_key())?;
        let (token, signature) = value.split_once('|')?;
        let message = Self::csrf_message(token, &self.csrf_binding(headers));
        self.auth
            .config()
            .verify_signature(CSRF_PURPOSE, &message, signature)
            .then(|| token.to_owned())
    }

    /// Whether links must be opened in the browser that requested them.
    pub(crate) fn same_browser_links(&self) -> bool {
        self.settings.same_browser_links
    }

    /// `Set-Cookie` binding links for `identifier` to this browser. Earlier
    /// bindings in `request_headers` are kept, so a second request does not
    /// invalidate the first link.
    ///
    /// The cookie holds only signatures of the normalized address, never the
    /// address, so it says nothing about the account and is the same shape
    /// whether or not the address may sign in.
    pub(crate) fn link_binding_cookie(
        &self,
        request_headers: &HeaderMap,
        identifier: &str,
    ) -> HeaderValue {
        let fresh = self.auth.config().sign(LINK_PURPOSE, identifier);
        let mut signatures = vec![fresh];
        for old in read(request_headers, &self.link_cookie_key())
            .as_deref()
            .unwrap_or_default()
            .split('.')
        {
            if !old.is_empty() && !signatures.iter().any(|s| s == old) {
                signatures.push(old.to_owned());
            }
        }
        signatures.truncate(MAX_BOUND_LINKS);
        let mut cookie = self.cookie(self.link_cookie_key(), signatures.join("."));
        cookie.set_max_age(self.auth.config().link_max_age);
        header_value(&cookie)
    }

    /// Whether this browser holds the binding for `identifier`.
    pub(crate) fn has_link_binding(&self, request_headers: &HeaderMap, identifier: &str) -> bool {
        let Some(value) = read(request_headers, &self.link_cookie_key()) else {
            return false;
        };
        value.split('.').take(MAX_BOUND_LINKS).any(|sig| {
            self.auth
                .config()
                .verify_signature(LINK_PURPOSE, identifier, sig)
        })
    }

    pub(crate) fn link_binding_removal_cookie(&self) -> HeaderValue {
        let mut cookie = self.cookie(self.link_cookie_key(), String::new());
        cookie.set_max_age(time::Duration::ZERO);
        cookie.set_expires(OffsetDateTime::UNIX_EPOCH);
        header_value(&cookie)
    }

    /// The client's CSRF token, minting one (and its cookie) if needed. Use it
    /// when rendering your own forms.
    ///
    /// The token is tied to the session in `request_headers`: after the person
    /// signs in or out, the old token stops working and this mints a new one.
    /// Ask again after either.
    pub fn csrf_token(&self, request_headers: &HeaderMap) -> CsrfToken {
        if let Some(token) = self.trusted_csrf_token(request_headers) {
            return CsrfToken {
                token,
                set_cookie: None,
            };
        }
        let token = random_hex(32);
        let message = Self::csrf_message(&token, &self.csrf_binding(request_headers));
        let signature = self.auth.config().sign(CSRF_PURPOSE, &message);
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
