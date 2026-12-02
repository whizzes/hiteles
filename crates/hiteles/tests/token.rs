use base64_payload::payload;
use hiteles::token::{Claims, JwsCodec, SessionTokenCodec};
use time::Duration;
use time::OffsetDateTime;

/// Minimal helper to read a JWT payload without extra dependencies.
mod base64_payload {
    pub fn payload(token: &str) -> serde_json::Value {
        let part = token.split('.').nth(1).unwrap();
        let bytes = decode(part);
        serde_json::from_slice(&bytes).unwrap()
    }
    fn decode(s: &str) -> Vec<u8> {
        let table = |c: u8| match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("bad base64url"),
        };
        let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0);
        for c in s.bytes() {
            buf = (buf << 6) | table(c) as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
        out
    }
}

fn now() -> OffsetDateTime {
    time::macros::datetime!(2030-01-01 00:00 UTC)
}

fn claims() -> Claims {
    Claims::new("u1", now(), now() + Duration::days(30))
}

#[test]
fn default_claims_only() {
    let codec = JwsCodec::new(vec![b"s1".to_vec()]);
    let token = codec.encode(&claims()).unwrap();
    let payload = payload(&token);
    let mut keys: Vec<_> = payload.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["exp", "iat", "jti", "sub"]);
    assert_eq!(payload["sub"], "u1");
}

#[test]
fn round_trip_returns_claims() {
    let codec = JwsCodec::new(vec![b"s1".to_vec()]);
    let c = claims();
    let token = codec.encode(&c).unwrap();
    assert_eq!(codec.decode(&token, now()), Some(c));
}

#[test]
fn tampered_token_is_rejected() {
    let codec = JwsCodec::new(vec![b"s1".to_vec()]);
    let token = codec.encode(&claims()).unwrap();
    let mut bad = token.clone();
    bad.pop();
    bad.push(if token.ends_with('A') { 'B' } else { 'A' });
    assert_eq!(codec.decode(&bad, now()), None);
    // Payload swap keeping the old signature.
    let other = codec
        .encode(&Claims::new("admin", now(), now() + Duration::days(1)))
        .unwrap();
    let spliced = format!(
        "{}.{}.{}",
        token.split('.').next().unwrap(),
        other.split('.').nth(1).unwrap(),
        token.split('.').nth(2).unwrap()
    );
    assert_eq!(codec.decode(&spliced, now()), None);
}

#[test]
fn expired_token_is_rejected_by_injected_clock() {
    let codec = JwsCodec::new(vec![b"s1".to_vec()]);
    let token = codec.encode(&claims()).unwrap();
    assert!(codec.decode(&token, now() + Duration::days(29)).is_some());
    assert_eq!(codec.decode(&token, now() + Duration::days(31)), None);
}

#[test]
fn token_signed_with_older_secret_verifies() {
    let old = JwsCodec::new(vec![b"old".to_vec()]);
    let rotated = JwsCodec::new(vec![b"new".to_vec(), b"old".to_vec()]);
    let token = old.encode(&claims()).unwrap();
    assert!(rotated.decode(&token, now()).is_some());
    // New tokens are signed with the first secret only.
    let fresh = rotated.encode(&claims()).unwrap();
    assert!(old.decode(&fresh, now()).is_none());
    assert!(
        JwsCodec::new(vec![b"new".to_vec()])
            .decode(&fresh, now())
            .is_some()
    );
}

#[test]
fn unknown_secret_is_rejected() {
    let a = JwsCodec::new(vec![b"a".to_vec()]);
    let b = JwsCodec::new(vec![b"b".to_vec()]);
    assert_eq!(b.decode(&a.encode(&claims()).unwrap(), now()), None);
}

#[test]
fn extra_claims_survive_but_cannot_override_standard_ones() {
    let codec = JwsCodec::new(vec![b"s".to_vec()]);
    let mut c = claims();
    c.extra.insert("role".into(), "admin".into());
    c.extra.insert("sub".into(), "attacker".into());
    let decoded = codec.decode(&codec.encode(&c).unwrap(), now()).unwrap();
    assert_eq!(decoded.sub, "u1");
    assert_eq!(decoded.extra["role"], "admin");
}

#[test]
fn garbage_is_rejected() {
    let codec = JwsCodec::new(vec![b"s".to_vec()]);
    assert_eq!(codec.decode("not-a-jwt", now()), None);
    assert_eq!(codec.decode("", now()), None);
}

#[test]
fn audience_must_match_when_configured() {
    let plain = JwsCodec::new(vec![b"s".to_vec()]);
    let api = JwsCodec::new(vec![b"s".to_vec()]).audience(Some("api".into()));
    let other = JwsCodec::new(vec![b"s".to_vec()]).audience(Some("web".into()));

    let token = api
        .encode(&claims().with_audience(Some("api".into())))
        .unwrap();
    assert_eq!(
        api.decode(&token, now()).unwrap().aud.as_deref(),
        Some("api")
    );
    assert!(other.decode(&token, now()).is_none());
    assert!(plain.decode(&token, now()).is_some());

    let no_aud = plain.encode(&claims()).unwrap();
    assert!(api.decode(&no_aud, now()).is_none());
}
