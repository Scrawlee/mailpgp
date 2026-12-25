use crate::{Error, Key};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DOMAINS: [&str; 5] = [
    "proton.me",
    "protonmail.com",
    "protonmail.ch",
    "pm.me",
    "proton.ch",
];
/// `mail.protonmail.ch` and `mailsec.protonmail.ch` receive Proton's mail.
const MX_SUFFIX: &str = ".protonmail.ch";
const DOMAIN_TTL: Duration = Duration::from_secs(24 * 3600);
const KEY_TTL: Duration = Duration::from_secs(3600);
const NO_KEY_TTL: Duration = Duration::from_secs(900);
/// After a failure, the question is asked again soon.
const FAILED_TTL: Duration = Duration::from_secs(60);
const MAX_REMEMBERED: usize = 10_000;
/// An answer longer than this is neither a key nor a DNS record: stop reading.
pub const MAX_ANSWER: usize = 256 * 1024;

/// Where the questions go.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// A DNS-over-HTTPS server that answers in JSON.
    pub dns_server: String,
    /// Proton's key server.
    pub key_server: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dns_server: "https://cloudflare-dns.com/dns-query".into(),
            key_server: "https://mail-api.proton.me/pks/lookup".into(),
        }
    }
}

/// What happened to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Encrypted end to end.
    Sealed,
    /// Untouched: Proton does not receive the mail of this domain.
    NotProton,
    /// Untouched: Proton has no usable key for this address.
    NoKey,
    /// Untouched: the DNS or the key server did not answer. Worth another try
    /// if the message must not leave in clear.
    LookupFailed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::NotProton => "not-proton",
            Self::NoKey => "no-key",
            Self::LookupFailed => "lookup-failed",
        }
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A GET to make for [`Directory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: String,
    /// The `Accept` header.
    pub accept: &'static str,
    subject: Subject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Subject {
    Domain(String),
    Address(String),
}

/// The next thing to do to find a key.
#[derive(Debug, Clone)]
pub enum Step {
    /// Make this request, give its result to [`Directory::answer`], and call
    /// [`Directory::next`] again.
    Fetch(Request),
    Found(Arc<Key>),
    /// There is no key, for this reason. Never [`Status::Sealed`].
    Missing(Status),
}

#[derive(Clone, Copy)]
struct Failed;

struct Remembered<T> {
    until: Instant,
    value: Result<T, Failed>,
}

/// Finds and remembers the keys of Proton addresses. It makes no request
/// itself: it says which ones to make.
///
/// Only addresses whose mail Proton receives are ever sent to Proton: its own
/// domains, and those whose mail servers are all Proton's. For any other
/// domain, only the DNS server is asked, about the domain alone.
pub struct Directory {
    config: Config,
    /// Whether Proton receives all the mail of a domain.
    domains: HashMap<String, Remembered<bool>>,
    keys: HashMap<String, Remembered<Option<Arc<Key>>>>,
}

impl Default for Directory {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl Directory {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            domains: HashMap::new(),
            keys: HashMap::new(),
        }
    }

    /// What to do to find the key of `address`.
    pub fn next(&mut self, address: &str) -> Result<Step, Error> {
        let address = normalize(address)?;
        let domain = &address[address.rfind('@').map_or(0, |at| at + 1)..];
        let now = Instant::now();
        if !DOMAINS.contains(&domain) {
            match recall(&self.domains, domain, now) {
                None => {
                    return Ok(Step::Fetch(Request {
                        url: with_query(
                            &self.config.dns_server,
                            &[("name", domain), ("type", "MX")],
                        ),
                        accept: "application/dns-json",
                        subject: Subject::Domain(domain.into()),
                    }));
                }
                Some(Err(Failed)) => return Ok(Step::Missing(Status::LookupFailed)),
                Some(Ok(false)) => return Ok(Step::Missing(Status::NotProton)),
                Some(Ok(true)) => {}
            }
        }
        Ok(match recall(&self.keys, &address, now) {
            None => Step::Fetch(Request {
                url: with_query(
                    &self.config.key_server,
                    &[("op", "get"), ("search", &address)],
                ),
                accept: "application/pgp-keys",
                subject: Subject::Address(address),
            }),
            Some(Err(Failed)) => Step::Missing(Status::LookupFailed),
            Some(Ok(None)) => Step::Missing(Status::NoKey),
            Some(Ok(Some(key))) => Step::Found(key.clone()),
        })
    }

    /// The result of a request: its HTTP status and body, or `None` if it got
    /// no answer.
    pub fn answer(&mut self, request: &Request, response: Option<(u16, &[u8])>) {
        let response = response.filter(|(_, body)| body.len() <= MAX_ANSWER);
        match &request.subject {
            Subject::Domain(domain) => {
                let value = match response {
                    Some((200, body)) => proton_receives(body).ok_or(Failed),
                    _ => Err(Failed),
                };
                remember(&mut self.domains, domain, value, |_| DOMAIN_TTL);
            }
            Subject::Address(address) => {
                let value = match response {
                    Some((200, body)) => Ok(std::str::from_utf8(body)
                        .ok()
                        .and_then(|text| Key::from_armored(text).ok())
                        .map(Arc::new)),
                    Some((404, _)) => Ok(None),
                    _ => Err(Failed),
                };
                remember(&mut self.keys, address, value, |key| {
                    if key.is_some() { KEY_TTL } else { NO_KEY_TTL }
                });
            }
        }
    }
}

fn recall<'a, T>(
    from: &'a HashMap<String, Remembered<T>>,
    name: &str,
    now: Instant,
) -> Option<Result<&'a T, Failed>> {
    let found = from.get(name).filter(|r| now < r.until)?;
    Some(found.value.as_ref().map_err(|e| *e))
}

fn remember<T>(
    into: &mut HashMap<String, Remembered<T>>,
    name: &str,
    value: Result<T, Failed>,
    ttl: impl Fn(&T) -> Duration,
) {
    let now = Instant::now();
    if into.len() >= MAX_REMEMBERED {
        into.retain(|_, r| now < r.until);
        if into.len() >= MAX_REMEMBERED {
            into.clear();
        }
    }
    let until = now + value.as_ref().map_or(FAILED_TTL, ttl);
    into.insert(name.into(), Remembered { until, value });
}

/// A bare address, in lowercase.
fn normalize(address: &str) -> Result<String, Error> {
    let (local, domain) = address.rsplit_once('@').ok_or(Error::InvalidAddress)?;
    let odd = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';');
    if local.is_empty() || address.len() > 320 || address.contains(odd) {
        return Err(Error::InvalidAddress);
    }
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() || domain.contains(['"', ':', '[', ']', '(', ')']) {
        return Err(Error::InvalidAddress);
    }
    Ok(format!("{local}@{domain}").to_lowercase())
}

fn with_query(url: &str, parameters: &[(&str, &str)]) -> String {
    let mut out = url.to_string();
    let mut separator = if url.contains('?') { '&' } else { '?' };
    for (name, value) in parameters {
        out.push(separator);
        separator = '&';
        out.push_str(name);
        out.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                out.push(byte.into());
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

/// From a DNS answer in JSON: whether every mail server of the domain is
/// Proton's. `None`: the DNS server could not tell.
fn proton_receives(json: &[u8]) -> Option<bool> {
    let answer: serde_json::Value = serde_json::from_slice(json).ok()?;
    match answer["Status"].as_i64()? {
        0 => {}
        // No such domain.
        3 => return Some(false),
        _ => return None,
    }
    let records: Vec<&str> = answer["Answer"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|record| record["type"] == 15)
        .filter_map(|record| record["data"].as_str())
        .collect();
    // `10 mail.protonmail.ch.`
    let ours = |record: &&str| {
        record.split_whitespace().nth(1).is_some_and(|host| {
            host.trim_end_matches('.')
                .to_ascii_lowercase()
                .ends_with(MX_SUFFIX)
        })
    };
    Some(!records.is_empty() && records.iter().all(ours))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosted(records: &[&str]) -> Option<bool> {
        let answer: Vec<_> = records
            .iter()
            .map(|data| serde_json::json!({ "type": 15, "data": data }))
            .collect();
        proton_receives(
            serde_json::json!({ "Status": 0, "Answer": answer })
                .to_string()
                .as_bytes(),
        )
    }

    #[test]
    fn a_domain_is_protons_when_all_its_servers_are() {
        assert_eq!(
            hosted(&["10 mail.protonmail.ch.", "20 mailsec.protonmail.ch."]),
            Some(true)
        );
        assert_eq!(hosted(&["10 MAIL.ProtonMail.ch"]), Some(true));
        for other in [
            &["10 mail.protonmail.ch.", "20 backup.example.com."][..],
            &["10 mail.protonmail.ch.evil.com."],
            &["10 evilprotonmail.ch."],
            &["1 aspmx.l.google.com."],
            &["0 ."],
            &["mail.protonmail.ch."],
            &[],
        ] {
            assert_eq!(hosted(other), Some(false), "{other:?}");
        }
    }

    #[test]
    fn a_dns_failure_is_not_a_no() {
        assert_eq!(proton_receives(br#"{"Status":3}"#), Some(false));
        assert_eq!(proton_receives(br#"{"Status":2}"#), None);
        assert_eq!(proton_receives(b"<html>"), None);
    }

    #[test]
    fn addresses() {
        assert_eq!(normalize("Bob@Proton.ME.").unwrap(), "bob@proton.me");
        for bad in [
            "",
            "bob",
            "@proton.me",
            "bob@",
            "Bob <bob@proton.me>",
            "bob@proton.me\r\nx",
            "a@proton.me,b@proton.me",
            "bob@[127.0.0.1]",
        ] {
            assert_eq!(normalize(bad), Err(Error::InvalidAddress), "{bad:?}");
        }
    }

    #[test]
    fn queries_are_escaped() {
        assert_eq!(
            with_query("https://a.b/c", &[("search", "a+b&c=d@proton.me")]),
            "https://a.b/c?search=a%2Bb%26c%3Dd%40proton.me"
        );
    }
}
