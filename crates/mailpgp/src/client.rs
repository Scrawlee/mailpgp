use crate::{Config, Directory, Error, Key, MAX_ANSWER, Request, Status, Step, seal_message};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// A message ready to be sent.
#[derive(Debug, Clone)]
pub struct Sealed {
    /// Encrypted, or the original message if there was no key.
    pub message: Vec<u8>,
    pub status: Status,
}

/// Seals messages, and remembers the keys it finds: keep one for the whole
/// program.
pub struct Sealer {
    http: reqwest::Client,
    directory: Mutex<Directory>,
}

impl Sealer {
    pub fn new() -> Result<Self, Error> {
        Self::with_config(Config::default())
    }

    pub fn with_config(config: Config) -> Result<Self, Error> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("mailpgp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| Error::Client(e.to_string()))?;
        Ok(Self {
            http,
            directory: Mutex::new(Directory::new(config)),
        })
    }

    /// Encrypts `message` (RFC 5322) if `recipient`, a bare address, has a key
    /// at Proton. Otherwise it comes back as it was.
    ///
    /// A message is encrypted for one recipient: call this once for each.
    pub async fn seal(&self, message: &[u8], recipient: &str) -> Result<Sealed, Error> {
        Ok(match self.find_key(recipient).await? {
            Ok(key) => Sealed {
                message: seal_message(message, &key)?,
                status: Status::Sealed,
            },
            Err(status) => Sealed {
                message: message.to_vec(),
                status,
            },
        })
    }

    /// The key of `address`, or why there is none.
    pub async fn find_key(&self, address: &str) -> Result<Result<Arc<Key>, Status>, Error> {
        loop {
            let step = self.directory().next(address)?;
            match step {
                Step::Found(key) => return Ok(Ok(key)),
                Step::Missing(status) => return Ok(Err(status)),
                Step::Fetch(request) => {
                    let response = self.fetch(&request).await;
                    let response = response.as_ref().map(|(status, body)| (*status, &body[..]));
                    self.directory().answer(&request, response);
                }
            }
        }
    }

    fn directory(&self) -> MutexGuard<'_, Directory> {
        self.directory.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn fetch(&self, request: &Request) -> Option<(u16, Vec<u8>)> {
        let mut response = self
            .http
            .get(&request.url)
            .header("accept", request.accept)
            .send()
            .await
            .ok()?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_ANSWER {
                return None;
            }
        }
        Some((response.status().as_u16(), body))
    }
}
