/*-
 * #%L
 * ngx_pep
 * %%
 * (C) tech@Spree GmbH, 2026, licensed for gematik GmbH
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 * #L%
 */

use crate::conf::{LocationConfig, MainConfig};
use crate::proxy_conf::pep_headers_applied;
use crate::user_role::UserRole;
use crate::{Module, ModuleCtx};
use anyhow::{Result, anyhow, bail};
use http::Uri;
use ngx::http::{HttpModuleLocationConf, HttpModuleMainConf, Request};

#[cfg(test)]
use {ambassador::delegatable_trait, mockall::automock};

#[cfg_attr(test, delegatable_trait)]
#[cfg_attr(test, automock)]
#[allow(clippy::needless_lifetimes)] // automock
pub trait RequestOps {
    fn method(&self) -> String;
    fn eigenurl_parts<'a>(&'a self) -> anyhow::Result<(&'a str, &'a str, Option<u16>)>;
    fn eigenurl_normalized(&self) -> anyhow::Result<http::Uri>;
    fn get_client_ip<'a>(&'a self) -> Option<&'a str>;
    fn get_authorization_token(&self) -> anyhow::Result<String>;
    fn get_header_in<'a, 'b>(&'a self, name: &'b str) -> Option<&'a str>;
    fn get_header_out<'a, 'b>(&'a self, name: &'b str) -> Option<&'a str>;
    // Set the per-request value of a `$zeta_*` nginx variable (`slot` is a `ZETA_VAR_*`). Most
    // are forwarded as the corresponding `ZETA-*` header by `proxy_set_header` in
    // proxy_headers.conf (which also drops any client-supplied copy); the A_28783 SIEM vars
    // (CLIENT_ID / CLIENT_ADDRESS) are instead read by `otel_span_attr`.
    fn set_zeta_upstream_header(&self, slot: usize, value: &str);
    /// A_25484-03: remember the validated token's user role for attack-detection logs.
    fn set_user_role(&self, role: UserRole);
    // additional *response* headers, will be added to response headers from upstream
    fn ensure_header_out(&mut self, name: &str, value: &str) -> anyhow::Result<()>;
    fn acceptable(&self, content_type: &str) -> anyhow::Result<bool>;
    // Whether the matched `proxy_pass` location included `proxy_headers.conf` (which strips
    // client credentials before forwarding). `None` if this isn't a proxy location.
    fn proxy_strips_present(&self) -> Option<bool>;
}

fn split_authority(authority: &str) -> Result<(&str, Option<u16>)> {
    if authority.is_empty() {
        bail!("empty authority");
    }

    // IPv6 literal: [2001:db8::1]:443
    if authority.starts_with('[')
        && let Some(end) = authority.find(']')
    {
        let host = &authority[..=end]; // include brackets
        let rest = &authority[end + 1..];
        if let Some(port_str) = rest.strip_prefix(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return Ok((host, Some(port)));
            }
            return Err(anyhow!("unparseable port {port_str}"));
        }
        return Ok((host, None));
    }

    // host or host:port
    if let Some(idx) = authority.rfind(':') {
        let (h, p) = authority.split_at(idx);
        let port_str = &p[1..];
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok((h, Some(port)));
        }
        return Err(anyhow!("unparseable port {port_str}"));
    }

    Ok((authority, None))
}

// RFC 7239 "Forwarded"
fn try_parse_forwarded_parts(
    forwarded: Option<&str>,
) -> (Option<&str>, Option<&str>, Option<&str>, Option<&str>) {
    forwarded.map_or((None, None, None, None), |forwarded| {
        let elem = forwarded.split(',').next().unwrap_or("").trim();
        let mut proto = None;
        let mut host = None;
        let mut src = None;
        let mut by = None;

        for part in elem.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let mut kv = part.splitn(2, '=');
            let key = kv.next().unwrap().trim().to_ascii_lowercase();
            let val = kv.next().unwrap_or("").trim().trim_matches('"');

            match key.as_str() {
                "proto" => proto = proto.or(Some(val)),
                "host" => host = host.or(Some(val)),
                "for" => src = src.or(Some(val)),
                "by" => by = by.or(Some(val)),
                _ => {}
            }
        }
        (by, src, host, proto)
    })
}

fn try_parse_forwarded_host(forwarded: Option<&str>) -> Option<(&str, &str, Option<u16>)> {
    let (_, _, host, proto) = try_parse_forwarded_parts(forwarded);
    match host {
        Some(host) => match split_authority(host) {
            Ok((host, port)) => Some((proto.unwrap_or("http"), host, port)),
            Err(_) => None,
        },
        None => None,
    }
}

fn try_parse_xforwarded<'a>(
    xfpr: Option<&'a str>,
    xfh: Option<&'a str>,
    xfpo: Option<&'a str>,
) -> Option<(&'a str, &'a str, Option<u16>)> {
    xfh.map(|xfh| match xfh.split_once(",") {
        Some((first, _)) => first.trim(),
        None => xfh.trim(),
    })
    .map(|host| {
        let xfpr = xfpr.unwrap_or("http");
        let proto = match xfpr.split_once(",") {
            Some((proto, _)) => proto.trim(),
            None => xfpr.trim(),
        };
        // Some servers set x-forwarded-host: name:443 x-forwarded-port:443 when given host:
        // name:443.
        // Strip the port number from x-forwarded-host and use it unless x-forwarded-port is also
        // specified
        let (host, port): (&str, Option<u16>) = match host.split_once(":") {
            Some((host, port)) => (host.trim(), port.trim().parse().ok()),
            None => (host, None),
        };

        match (
            xfpo.map(|xfpo| {
                match xfpo.split_once(",") {
                    Some((port, _)) => port,
                    None => xfpo,
                }
                .trim()
                .parse::<u16>()
            }),
            port,
        ) {
            (Some(Ok(xfpo)), _) => (proto, host, Some(xfpo)),
            (_, Some(port)) => (proto, host, Some(port)),
            (_, None) => (proto, host, None),
        }
    })
}

fn try_parse_x_forwarded_for(xffor: Option<&str>) -> Option<&str> {
    xffor.and_then(|value| {
        let addr = value.split(',').next()?.trim();
        // bracketed IPv6
        if addr.starts_with('[')
            && let Some(end) = addr.find(']')
        {
            // Extract the IPv6 address without brackets
            return Some(&addr[1..end]);
        }
        // IPv4 with optional port
        if addr.matches('.').count() == 3 {
            if let Some(end) = addr.find(':') {
                return Some(&addr[..end]);
            }
            return Some(addr);
        }
        // assumed plain IPv6
        if addr.find(':').is_some() {
            return Some(addr);
        }
        // something else
        None
    })
}

fn try_parse_host(host: Option<&str>) -> Option<(&str, &str, Option<u16>)> {
    host.and_then(|host| match split_authority(host.trim()) {
        Ok((host, port)) => Some(("http", host, port)),
        Err(_) => None,
    })
}

/// Appends one byte of a path to `out`, in normal form.
///
/// The same path can be written in several ways: `/a|b`, `/a%7Cb` and `/a%7cb` mean the same.
/// Before two paths are compared, both are converted to one fixed form, the normal form:
/// - Unreserved bytes (`A-Z a-z 0-9 - . _ ~`) stay as they are.
/// - Every other byte becomes a percent-escape with uppercase hex digits: `|` becomes `%7C`.
/// - Exception: a raw `/` or `;` stays as it is. They separate path segments and path parameters,
///   and servers differ on whether `%2F` and `%3B` mean the same. So if the byte came as an escape
///   (`escaped`), it stays an escape and is not equal to the raw one.
fn push_path_byte(out: &mut String, byte: u8, escaped: bool) {
    use std::fmt::Write;

    match byte {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
            out.push(byte as char)
        }
        b'/' | b';' if !escaped => out.push(byte as char),
        _ => {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

/// The path of a request, converted to normal form (see `push_path_byte`).
///
/// nginx has already decoded the path: `/a%23b` arrives as `/a#b`, `/a%2523b` as `/a%23b`. So every
/// byte here is plain data. A `?`, `#` or `%` is not a delimiter or the start of an escape, and is
/// escaped again. nginx cannot be undone for what it merged when decoding: `%2F` and `/`, `%3B`
/// and `;`, `%3A` and `:` arrive identical.
fn encode_request_path(decoded: &str) -> String {
    let mut encoded = String::with_capacity(decoded.len());
    for byte in decoded.bytes() {
        push_path_byte(&mut encoded, byte, false);
    }
    encoded
}

/// The path of an `htu`, converted to the same normal form as the request path (see
/// `push_path_byte`).
///
/// The client may write the path as it likes, raw or escaped: `|` or `%7c`, `:` or `%3a`. Every
/// escape (`%XX`) is decoded and then written again in normal form. So `/a|b` and `/a%7cb` both
/// become `/a%7Cb`, which is also what the request path `/a|b` becomes. RFC 9449 4.3 asks for this
/// before the `htu` is compared (RFC 3986 6.2.2.1: uppercase hex digits; 6.2.2.2: escapes of
/// unreserved bytes are decoded). Dot segments (`/./`, `/../`) are not touched: nginx has already
/// removed them from the request path, so an `htu` that still has them cannot match it.
fn normalize_path(path: &str) -> String {
    let hex = |byte: Option<&u8>| byte.and_then(|&byte| (byte as char).to_digit(16));
    let bytes = path.as_bytes();
    let mut normalized = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(high), Some(low)) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2)))
        {
            push_path_byte(&mut normalized, (high * 16 + low) as u8, true);
            i += 3;
        } else {
            push_path_byte(&mut normalized, bytes[i], false);
            i += 1;
        }
    }
    normalized
}

/// The scheme or host that the forwarding headers name cannot be part of an address: the host is
/// not a host name or IP address (it carries a path, `?`, `#`, `@`, a quote, ...), or the scheme
/// is unknown and no port is given. The client can set those headers, so `pep_handler` reports
/// this as an attempt on the DPoP binding. Any other failure to determine the address stays an
/// internal error. The message does not repeat the value, which the client chose.
#[derive(Debug, thiserror::Error)]
#[error("request address invalid: {0}")]
pub struct InvalidRequestAddress(String);

/// Checks the characters of a host, as a `Host` header or a `Forwarded` `host` carries it without
/// the port: letters, digits, `-`, `.` and `_` for a host name, or hex digits, `:` and `.` between
/// brackets for an IP literal. A path, `?`, `#`, `@` (user information), quotes, `;`, `,` and white
/// space do not belong in a host and are refused. The structure is not checked: `[::::]` passes.
/// That is enough to keep such characters out of the address, the logs and the `Forwarded` header
/// that the ASL handler sends to the loopback request.
fn check_host(host: &str) -> std::result::Result<(), InvalidRequestAddress> {
    let valid = match host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        Some(address) => {
            !address.is_empty()
                && address
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b':' || byte == b'.')
        }
        None => {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        }
    };
    if valid {
        Ok(())
    } else {
        Err(InvalidRequestAddress(
            "host is not a host name or IP address".to_string(),
        ))
    }
}

/// A scheme as RFC 3986 writes it: a letter, then letters, digits, `+`, `-` or `.`.
fn check_scheme(scheme: &str) -> std::result::Result<(), InvalidRequestAddress> {
    let mut bytes = scheme.bytes();
    let valid = bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(InvalidRequestAddress("scheme is not valid".to_string()))
    }
}

pub fn normalized_uri(scheme: &str, host: &str, port: Option<u16>, path: &str) -> Result<Uri> {
    check_scheme(scheme)?;
    check_host(host)?;
    let scheme = scheme.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    let port = port
        .or(match scheme.as_str() {
            // NOTE: wss? shouldn't be possible from either eigenurl nor dpop — it's a client-side
            // concern; the protocol is https?. We'll allow it for compatibility reasons only.
            "https" | "wss" => Some(443),
            "http" | "ws" => Some(80),
            _ => None,
        })
        .ok_or_else(|| {
            InvalidRequestAddress("unknown scheme, and no port specified".to_string())
        })?;

    // The parts are assembled structurally, never as text that is parsed again. As text, a host
    // taken from a forwarding header could carry `/`, `?` or `#` and decide which part of the
    // address the parser takes as authority, path and fragment (the fragment is dropped without
    // an error): the DPoP `htu` would then be compared with something other than the request.
    // `check_host` refuses such a host; the authority parser is a second guard.
    let authority = match (scheme.as_str(), port) {
        ("https" | "wss", 443) | ("http" | "ws", 80) => host,
        (_, port) => format!("{host}:{port}"),
    };
    // `path` is a URL path, escapes allowed. Convert it to normal form, so that the request path
    // and the `htu` path can be compared. (The request path goes through `encode_request_path`
    // first: nginx has decoded it, so it is not yet a URL path.)
    let path = normalize_path(path);
    let path = if path.is_empty() { "/" } else { path.as_str() };

    Ok(Uri::builder()
        .scheme(scheme.as_str())
        .authority(authority.as_str())
        .path_and_query(path)
        .build()
        .map_err(|err| InvalidRequestAddress(err.to_string()))?)
}

impl RequestOps for ngx::http::Request {
    fn method(&self) -> String {
        self.method().to_string()
    }

    fn eigenurl_parts(&self) -> Result<(&str, &str, Option<u16>)> {
        // checked here, where every use of the parts starts: the ASL handler writes them into the
        // `Forwarded` header of its loopback request, not only into an address
        let (scheme, host, port) = try_parse_forwarded_host(self.get_header_in("forwarded"))
            .or_else(|| {
                try_parse_xforwarded(
                    self.get_header_in("x-forwarded-proto"),
                    self.get_header_in("x-forwarded-host"),
                    self.get_header_in("x-forwarded-port"),
                )
            })
            .or_else(|| try_parse_host(self.get_header_in("host")))
            .ok_or_else(|| anyhow!("unable to determine eigenurl from Request"))?;
        check_scheme(scheme)?;
        check_host(host)?;
        Ok((scheme, host, port))
    }

    /// NOTE: does not contain query, per rfc9449 (DPoP)
    fn eigenurl_normalized(&self) -> Result<Uri> {
        let (scheme, host, port) = self.eigenurl_parts()?;
        normalized_uri(
            scheme,
            host,
            port,
            &encode_request_path(self.path().to_str()?),
        )
    }

    fn get_client_ip(&self) -> Option<&str> {
        try_parse_forwarded_parts(self.get_header_in("forwarded"))
            .1
            .or_else(|| try_parse_x_forwarded_for(self.get_header_in("x-forwarded-for")))
            .or_else(|| self.get_header_in("x-real-ip").map(|v| v.trim()))
            // No proxy in front of us (local dev, or PEP as the edge): fall back
            // to the actual TCP peer, which nginx records as the connection's
            // addr_text ($remote_addr). Used only when no forwarding header is
            // present, so it never overrides a trusted proxy's claim.
            .or_else(|| {
                let c = self.connection();
                if c.is_null() {
                    return None;
                }
                let addr = unsafe { (*c).addr_text };
                if addr.len == 0 {
                    return None;
                }
                let bytes = unsafe { std::slice::from_raw_parts(addr.data as *const u8, addr.len) };
                std::str::from_utf8(bytes).ok()
            })
    }

    fn get_header_in(&self, name: &str) -> Option<&str> {
        self.headers_in_iterator()
            .find(|(k, _)| k.to_str().is_ok_and(|s| s.eq_ignore_ascii_case(name)))
            .and_then(|(_, v)| v.to_str().ok())
    }

    fn get_header_out(&self, name: &str) -> Option<&str> {
        self.headers_out_iterator()
            .find(|(k, _)| k.to_str().is_ok_and(|s| s.eq_ignore_ascii_case(name)))
            .and_then(|(_, v)| v.to_str().ok())
    }

    // we accept DPoP-bound access tokens in Bearer for compatibility reasons
    fn get_authorization_token(&self) -> Result<String> {
        self.get_header_in("authorization")
            .and_then(|v| v.split_once(' '))
            .and_then(
                |(scheme, token)| match scheme.to_ascii_lowercase().as_str() {
                    "bearer" => Some(token),
                    "dpop" => Some(token),
                    _ => None,
                },
            )
            .ok_or_else(|| anyhow!("no token"))
            .map(String::from)
    }

    fn set_zeta_upstream_header(&self, slot: usize, value: &str) {
        ModuleCtx::set_zeta_var(self, slot, value);
    }

    fn set_user_role(&self, role: UserRole) {
        ModuleCtx::set_user_role(self, role);
    }

    fn ensure_header_out(&mut self, name: &str, value: &str) -> Result<()> {
        if let Some(existing) = self.get_header_out(name)
            && existing != value
        {
            anyhow::bail!("out header {name}: conflicting value declarations: {value}, {existing}")
        }
        self.add_header_out(name, value)
            .ok_or(anyhow!("null table pointer"))
    }

    fn acceptable(&self, content_type: &str) -> Result<bool> {
        let (media_type, sub_type) = content_type
            .split_once('/')
            .ok_or_else(|| anyhow!("invalid content_type: {content_type}"))?;

        let accept = match self.get_header_in("accept") {
            Some(v) => v,
            // no Accept — everything is acceptable
            None => return Ok(true),
        };

        for part in accept.split(',').map(str::trim) {
            // strip any ;q=0.8…
            let (mtst, _) = part.split_once(';').unwrap_or((part, ""));

            let (mt, st) = match mtst.split_once('/') {
                Some((mt, st)) => (mt.trim(), st.trim()),
                None => continue, // malformed, ignore item
            };

            if (mt == "*" || mt == media_type) && (st == "*" || st == sub_type) {
                return Ok(true);
            }
        }

        Ok(false)
    }

    fn proxy_strips_present(&self) -> Option<bool> {
        // SAFETY: `self` is a live request, so its raw `ngx_http_request_t` is valid.
        unsafe { pep_headers_applied(self.as_ref()) }
    }
}

pub trait ConfigOps {
    fn main_config(&self) -> Result<&MainConfig>;
    fn location_config(&self) -> Result<&LocationConfig>;
}

impl ConfigOps for Request {
    fn main_config(&self) -> Result<&MainConfig> {
        Module::main_conf(self).ok_or_else(|| anyhow::anyhow!("no main config"))
    }

    fn location_config(&self) -> Result<&LocationConfig> {
        Module::location_conf(self).ok_or_else(|| anyhow::anyhow!("no location config"))
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use http::Uri;

    use super::*;

    #[test]
    fn test_try_parse_forwarded_parts() {
        // None input
        assert_eq!((None, None, None, None), try_parse_forwarded_parts(None));
        // Empty string
        assert_eq!(
            (None, None, None, None),
            try_parse_forwarded_parts(Some(""))
        );
        // Single fields
        assert_eq!(
            Some("10.0.0.1"),
            try_parse_forwarded_parts(Some("by=10.0.0.1")).0
        );
        assert_eq!(
            Some("192.168.1.1"),
            try_parse_forwarded_parts(Some("for=192.168.1.1")).1
        );
        assert_eq!(
            Some("example.com"),
            try_parse_forwarded_parts(Some("host=example.com")).2
        );
        assert_eq!(
            Some("https"),
            try_parse_forwarded_parts(Some("proto=https")).3
        );
        // All fields
        assert_eq!(
            (
                Some("10.0.0.1"),
                Some("192.168.1.1"),
                Some("example.com"),
                Some("https")
            ),
            try_parse_forwarded_parts(Some(
                "for=192.168.1.1;proto=https;host=example.com;by=10.0.0.1"
            ))
        );
        // Quoted values
        assert_eq!(
            (
                None,
                Some("192.168.1.1"),
                Some("example.com"),
                Some("https")
            ),
            try_parse_forwarded_parts(Some(
                r#"for="192.168.1.1";proto="https";host="example.com""#
            ))
        );
        // Whitespace handling
        assert_eq!(
            (
                None,
                Some("192.168.1.1"),
                Some("example.com"),
                Some("https")
            ),
            try_parse_forwarded_parts(Some(
                "  for = 192.168.1.1 ; proto = https ; host = example.com  "
            ))
        );
        // Case-insensitive keys
        assert_eq!(
            (
                Some("10.0.0.1"),
                Some("192.168.1.1"),
                Some("example.com"),
                Some("https")
            ),
            try_parse_forwarded_parts(Some(
                "FOR=192.168.1.1;PROTO=https;Host=example.com;By=10.0.0.1"
            ))
        );
        // Multiple forwarded entries
        assert_eq!(
            Some("192.168.1.1"),
            try_parse_forwarded_parts(Some("for=192.168.1.1, for=172.16.0.1")).1
        );
        // Empty value
        assert_eq!(
            (None, Some(""), None, Some("https")),
            try_parse_forwarded_parts(Some("for=;proto=https"))
        );
        // Missing equals
        assert_eq!(
            (None, Some(""), None, Some("https")),
            try_parse_forwarded_parts(Some("for;proto=https"))
        );
        // Unknown fields skipped
        assert_eq!(
            (None, Some("192.168.1.1"), None, Some("https")),
            try_parse_forwarded_parts(Some("for=192.168.1.1;unknown=value;proto=https"))
        );
        // IPv6 address
        assert_eq!(
            Some("[2001:db8:cafe::17]"),
            try_parse_forwarded_parts(Some(r#"for="[2001:db8:cafe::17]""#)).1
        );
        // IPv6 with port
        assert_eq!(
            Some("[2001:db8:cafe::17]:4711"),
            try_parse_forwarded_parts(Some(r#"for="[2001:db8:cafe::17]:4711""#)).1
        );
        // Empty parts skipped
        assert_eq!(
            (None, Some("192.168.1.1"), None, Some("https")),
            try_parse_forwarded_parts(Some(";;for=192.168.1.1;;proto=https;;"))
        );
        // Duplicate keys (first wins)
        assert_eq!(
            Some("192.168.1.1"),
            try_parse_forwarded_parts(Some("for=192.168.1.1;for=172.16.0.1")).1
        );
    }

    #[test]
    fn test_forwarded_host() {
        assert_eq!(None, try_parse_forwarded_host(None));
        // regular, no port
        assert_eq!(
            Some(("http", "some_host", None)),
            try_parse_forwarded_host(Some(
                "Forwarded: by=someone;for=client;host=some_host;proto=http"
            ))
        );
        // regular, with port
        assert_eq!(
            Some(("http", "some_host", Some(1234))),
            try_parse_forwarded_host(Some("Forwarded: by=someone;for=client;host=some_host:1234"))
        );
        // None with unparseable port
        assert_eq!(
            None,
            try_parse_forwarded_host(Some(
                "Forwarded: by=someone;for=client;host=some_host:invalid"
            ))
        );
        // None without host
        assert_eq!(
            None,
            try_parse_forwarded_host(Some("Forwarded: by=someone;for=client"))
        );
    }

    #[test]
    fn test_xforwarded() {
        // always None without x-forwarded-host
        assert_eq!(None, try_parse_xforwarded(None, None, None));
        assert_eq!(
            None,
            try_parse_xforwarded(Some("https"), None, Some("1234"))
        );
        // default http
        assert_eq!(
            Some(("http", "host", None)),
            try_parse_xforwarded(None, Some("host"), None)
        );
        // http if specified
        assert_eq!(
            Some(("http", "host", None)),
            try_parse_xforwarded(Some("http"), Some("host"), None)
        );
        // with port
        assert_eq!(
            Some(("http", "host", Some(1234))),
            try_parse_xforwarded(None, Some("host"), Some("1234"))
        );
        // ignore unparseable port
        assert_eq!(
            Some(("https", "host", None)),
            try_parse_xforwarded(Some("https"), Some("host"), Some("weird"))
        );
        // with port in x-forwarded-host and x-forwarded-port — use xfpo
        assert_eq!(
            Some(("https", "host", Some(2))),
            try_parse_xforwarded(Some("https"), Some("host:1"), Some("2"))
        );
        // with port in x-forwarded-host and no x-forwarded-port
        assert_eq!(
            Some(("https", "host", Some(1))),
            try_parse_xforwarded(Some("https"), Some("host:1"), None)
        );
        // multi-valued
        assert_eq!(
            Some(("https", "host", Some(1234))),
            try_parse_xforwarded(Some("https,http"), Some("host,another"), Some("1234,777"))
        );
    }

    #[test]
    fn test_host() {
        assert_eq!(None, try_parse_host(None));
        // with port
        assert_eq!(
            Some(("http", "host", Some(123))),
            try_parse_host(Some("host:123"))
        );
        // with unparseable port
        assert_eq!(None, try_parse_host(Some("host:invalid")));
    }

    // The htu comparison must not run on an address the request does not have: a forwarding
    // header host that carries a path and `#:<port>` used to end the parsed address at the `#`.
    #[test]
    fn normalized_uri_rejects_host_with_url_delimiters() {
        for host in [
            "pep:8081/path#",
            "pep:8081/path",
            "pep#",
            "pep?x",
            "pep:8081/path#:8081",
            // not a host name: user information, quotes, separators, white space, a port, empty
            "pep@evil.example",
            "user:pw@pep",
            "pep\"x",
            "pep\";for=\"1.2.3.4",
            "pep;x",
            "pep,x",
            "pe p",
            "pep:8081",
            "",
            "[::1",
            "[]",
            "[zz]",
        ] {
            let err = normalized_uri("http", host, Some(8081), "/real")
                .expect_err(&format!("host {host:?} was accepted"));
            assert!(err.is::<InvalidRequestAddress>(), "{host:?}: {err:?}");
        }
    }

    #[test]
    fn scheme_without_an_address_is_refused() {
        // not a scheme, or unknown and without a port to say where it goes
        for (scheme, port) in [
            ("ht tp", Some(80)),
            ("ht;tp", Some(80)),
            ("http\"", Some(80)),
            ("", Some(80)),
            ("1http", Some(80)),
            ("gopher", None),
        ] {
            let err = normalized_uri(scheme, "host", port, "/").expect_err("refused");
            assert!(err.is::<InvalidRequestAddress>(), "{scheme:?}: {err:?}");
        }
        // an unknown scheme with a port is still an address (it will not match a real `htu`)
        assert!(normalized_uri("gopher", "host", Some(70), "/").is_ok());
    }

    #[test]
    fn host_names_and_ip_literals_are_accepted() -> Result<()> {
        for host in [
            "localhost",
            "127.0.0.1",
            "pep.example",
            "Pep_1.Example.",
            "[::1]",
            "[2001:db8::1]",
            "[::ffff:1.2.3.4]",
        ] {
            normalized_uri("https", host, None, "/")
                .map_err(|err| anyhow!("host {host:?}: {err}"))?;
        }
        Ok(())
    }

    // `normalize_path` only sees what `Uri` lets through when the `htu` is parsed (`verify_dpop`).
    // Raw `"`, `\`, `^`, `{`, `|`, `}` and non-ASCII bytes pass and are normalized; a raw space,
    // `<`, `>` or backtick does not pass, and the proof is refused.
    #[test]
    fn raw_characters_that_uri_accepts_and_refuses_in_an_htu_path() {
        for c in ['"', '\\', '^', '{', '|', '}', '\u{e4}'] {
            let htu = format!("http://host/a{c}b");
            assert!(htu.parse::<Uri>().is_ok(), "{c:?} is refused by Uri");
        }
        for c in [' ', '<', '>', '`'] {
            let htu = format!("http://host/a{c}b");
            assert!(htu.parse::<Uri>().is_err(), "{c:?} is accepted by Uri");
        }
    }

    #[test]
    fn crafted_forwarded_host_does_not_yield_an_address() {
        let (scheme, host, port) =
            try_parse_forwarded_host(Some("host=\"pep:8081/victim#:8081\";proto=http"))
                .expect("forwarded host");
        assert!(normalized_uri(scheme, host, port, "/real").is_err());

        let (scheme, host, port) =
            try_parse_host(Some("pep:8081/victim#:8081")).expect("host header");
        assert!(normalized_uri(scheme, host, port, "/real").is_err());

        // X-Forwarded-Host has a parsing path of its own (split at the first `:`)
        let (scheme, host, port) =
            try_parse_xforwarded(None, Some("pep/victim#:8081"), None).expect("x-forwarded-host");
        assert!(normalized_uri(scheme, host, port, "/real").is_err());
    }

    #[test]
    fn request_path_is_converted_to_normal_form() -> Result<()> {
        for (decoded, encoded) in [
            ("/a/b-c_d.e~f", "/a/b-c_d.e~f"),
            ("/a#b", "/a%23b"),
            ("/a?b", "/a%3Fb"),
            // nginx decodes `%2523` to `%23`: the percent sign is data
            ("/a%23b", "/a%2523b"),
            ("/100%", "/100%25"),
            ("/my doc", "/my%20doc"),
            ("/\u{e4}", "/%C3%A4"),
            ("/q\"<>\\^`{|}", "/q%22%3C%3E%5C%5E%60%7B%7C%7D"),
            // everything but unreserved bytes is escaped; only `/` and `;` stay raw
            (
                "/a:b@c,d+e=f&g$h!i'(j)*[k]",
                "/a%3Ab%40c%2Cd%2Be%3Df%26g%24h%21i%27%28j%29%2A%5Bk%5D",
            ),
            ("/a;b/c", "/a;b/c"),
        ] {
            assert_eq!(encoded, encode_request_path(decoded));
        }

        // `#` and `%` stay apart in the address (`%23` and `%2523`); the address has no query
        let hash = normalized_uri("http", "host", Some(123), &encode_request_path("/a#b"))?;
        let percent = normalized_uri("http", "host", Some(123), &encode_request_path("/a%23b"))?;
        assert_eq!("http://host:123/a%23b".parse::<Uri>()?, hash);
        assert_eq!("http://host:123/a%2523b".parse::<Uri>()?, percent);
        assert_ne!(hash, percent);
        let question = normalized_uri("http", "host", Some(123), &encode_request_path("/a?b"))?;
        assert!(question.query().is_none());
        Ok(())
    }

    // The htu path and the request path have the same normal form. Each pair is the path as the
    // client writes it in the htu, and the path nginx hands over for the same request.
    #[test]
    fn htu_path_and_request_path_have_the_same_normal_form() -> Result<()> {
        let htu = |path: &str| normalized_uri("http", "host", Some(123), path);
        let request = |decoded: &str| {
            normalized_uri("http", "host", Some(123), &encode_request_path(decoded))
        };

        for (htu_path, request_decoded) in [
            // the characters `url` (reqwest) leaves raw, and others a client may leave raw
            ("/a|b", "/a|b"),
            ("/a^b", "/a^b"),
            ("/a{b}", "/a{b}"),
            ("/a\"b", "/a\"b"),
            ("/a\\b", "/a\\b"),
            ("/\u{e4}", "/\u{e4}"),
            // the same, escaped; lowercase hex
            ("/a%7Cb", "/a|b"),
            ("/a%7cb", "/a|b"),
            ("/a%5eb", "/a^b"),
            ("/%C3%A4", "/\u{e4}"),
            // an escape of an unreserved byte is that byte
            ("/%41bc", "/Abc"),
            ("/a%2Db%7Ec", "/a-b~c"),
            // what other encoders write (Python quote, JavaScript encodeURIComponent) or leave
            // raw (url): the same path either way
            ("/a%3Ab", "/a:b"),
            ("/a:b", "/a:b"),
            ("/x%40y", "/x@y"),
            ("/a%2Bb%2Cc%3Dd%26e%24f", "/a+b,c=d&e$f"),
            ("/a%21b%27c%28d%29e%2Af", "/a!b'c(d)e*f"),
            ("/a%5Bb%5D", "/a[b]"),
            ("/a;b", "/a;b"),
            // the escapes for `#`, `?` and `%` are data in the request path
            ("/a%23b", "/a#b"),
            ("/a%3Fb", "/a?b"),
            ("/a%25b", "/a%b"),
            // a malformed escape is a literal percent sign
            ("/a%zzb", "/a%zzb"),
            ("/a%4", "/a%4"),
        ] {
            assert_eq!(
                htu(htu_path)?,
                request(request_decoded)?,
                "htu {htu_path:?} and request {request_decoded:?}"
            );
        }

        // different paths stay different
        assert_ne!(htu("/a%2Fb")?, request("/a/b")?); // an escaped slash is not a segment border
        assert_ne!(htu("/a%3Bb")?, request("/a;b")?); // nor is an escaped `;` a path parameter
        assert_ne!(htu("/a%23b")?, request("/a%23b")?); // `%2523` arrives as `%23`: a percent sign
        assert_ne!(htu("/a%7Cb")?, request("/a%7Cb")?);
        assert_ne!(htu("/a")?, request("/b")?);
        Ok(())
    }

    // A path that is already in normal form does not change when it is normalized again.
    #[test]
    fn normalizing_the_encoded_request_path_changes_nothing() {
        for decoded in (0u8..=0x7F)
            .map(|byte| format!("/a{}b", byte as char))
            .chain([
                "/\u{e4}x".to_string(),
                "/\u{20ac}".to_string(),
                "/%41".to_string(),
            ])
        {
            let encoded = encode_request_path(&decoded);
            assert_eq!(encoded, normalize_path(&encoded), "{decoded:?}");
        }
    }

    #[test]
    fn test_normalized_uri() -> Result<()> {
        assert_eq!(
            "https://host".parse::<Uri>()?,
            normalized_uri("https", "host", None, "")?
        );
        assert_eq!(
            "https://host".parse::<Uri>()?,
            normalized_uri("https", "host", Some(443), "")?
        );
        assert_eq!(
            "https://host:123".parse::<Uri>()?,
            normalized_uri("https", "host", Some(123), "")?
        );

        assert_eq!(
            "http://host".parse::<Uri>()?,
            normalized_uri("http", "host", None, "")?
        );
        assert_eq!(
            "http://host".parse::<Uri>()?,
            normalized_uri("http", "host", Some(80), "")?
        );
        assert_eq!(
            "http://host:123".parse::<Uri>()?,
            normalized_uri("http", "host", Some(123), "")?
        );

        assert_eq!(
            "http://host:123/path".parse::<Uri>()?,
            normalized_uri("http", "host", Some(123), "/path")?
        );

        assert_eq!(
            "ws://host/path".parse::<Uri>()?,
            normalized_uri("ws", "host", Some(80), "/path")?
        );
        assert_eq!(
            "ws://host/path".parse::<Uri>()?,
            normalized_uri("ws", "host", None, "/path")?
        );
        assert_eq!(
            "ws://host:123/path".parse::<Uri>()?,
            normalized_uri("ws", "host", Some(123), "/path")?
        );

        assert_eq!(
            "wss://host/path".parse::<Uri>()?,
            normalized_uri("wss", "host", Some(443), "/path")?
        );
        assert_eq!(
            "wss://host/path".parse::<Uri>()?,
            normalized_uri("wss", "host", None, "/path")?
        );
        assert_eq!(
            "wss://host:123/path".parse::<Uri>()?,
            normalized_uri("wss", "host", Some(123), "/path")?
        );
        Ok(())
    }

    #[test]
    fn test_x_forwarded_for() {
        // Plain IPv4
        assert_eq!(
            Some("192.168.1.1"),
            try_parse_x_forwarded_for(Some("192.168.1.1"))
        );
        // Plain IPv6
        assert_eq!(
            Some("2001:db8::1"),
            try_parse_x_forwarded_for(Some("2001:db8::1"))
        );
        // IPv6 in brackets
        assert_eq!(
            Some("2001:db8::1"),
            try_parse_x_forwarded_for(Some("[2001:db8::1]"))
        );
        // IPv4 with port
        assert_eq!(
            Some("192.168.1.1"),
            try_parse_x_forwarded_for(Some("192.168.1.1:8080"))
        );
        // IPv6 in brackets with port
        assert_eq!(
            Some("2001:db8::1"),
            try_parse_x_forwarded_for(Some("[2001:db8::1]:8080"))
        );
        // Multiple values
        assert_eq!(
            Some("192.168.1.1"),
            try_parse_x_forwarded_for(Some("192.168.1.1, 10.0.0.1, 172.16.0.1"))
        );
        // Multiple with IPv6
        assert_eq!(
            Some("2001:db8::1"),
            try_parse_x_forwarded_for(Some("[2001:db8::1], 192.168.1.1"))
        );
        // Whitespace handling
        assert_eq!(
            Some("192.168.1.1"),
            try_parse_x_forwarded_for(Some("  192.168.1.1  , 10.0.0.1"))
        );
        // Empty string
        assert_eq!(None, try_parse_x_forwarded_for(Some("")));
        // No header
        assert_eq!(None, try_parse_x_forwarded_for(None));
    }
}
