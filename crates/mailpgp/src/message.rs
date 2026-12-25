use crate::{Error, Key};
use std::borrow::Cow;

/// `message` (RFC 5322) as PGP/MIME (RFC 3156), encrypted to `key`.
///
/// The body, the attachments and the headers that describe them are
/// encrypted. The other headers stay readable, the subject included: mail
/// servers need them, and Proton does not read encrypted ones.
pub fn seal_message(message: &[u8], key: &Key) -> Result<Vec<u8>, Error> {
    let message = with_crlf(message);
    let (headers, body) = split(&message)?;

    let mut outer = Vec::new();
    let mut inner = Vec::new();
    let mut typed = false;
    for header in headers {
        let name = name(header).ok_or(Error::InvalidMessage)?;
        if name.eq_ignore_ascii_case("Content-Type") {
            typed = true;
            let value = value(header).to_ascii_lowercase();
            if value.starts_with(b"multipart/encrypted")
                || value.starts_with(b"application/pkcs7-mime")
            {
                return Err(Error::AlreadyEncrypted);
            }
        }
        let content = name
            .get(..8)
            .is_some_and(|start| start.eq_ignore_ascii_case("Content-"));
        if content {
            inner.extend_from_slice(header);
        } else if !name.eq_ignore_ascii_case("MIME-Version") {
            outer.extend_from_slice(header);
        }
    }
    if !typed {
        inner.extend_from_slice(b"Content-Type: text/plain\r\n");
    }
    inner.extend_from_slice(b"\r\n");
    inner.extend_from_slice(body);

    let armored = key.encrypt(&inner)?;
    let armored = with_crlf(armored.trim_end().as_bytes()).into_owned();
    // Armor has no line that starts with "--sealed".
    let boundary = format!("sealed-{:032x}", rand::random::<u128>());
    outer.extend_from_slice(
        format!(
            "MIME-Version: 1.0\r\n\
             Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\";\r\n\
             \x20boundary=\"{boundary}\"\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: application/pgp-encrypted\r\n\
             \r\n\
             Version: 1\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
             Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\
             \r\n"
        )
        .as_bytes(),
    );
    outer.extend_from_slice(&armored);
    outer.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok(outer)
}

/// Lines ending in CRLF, as mail requires: some libraries write bare LFs until
/// the message is sent. A message whose first line has a CRLF is left alone.
fn with_crlf(text: &[u8]) -> Cow<'_, [u8]> {
    let Some(first) = text.iter().position(|b| *b == b'\n') else {
        return text.into();
    };
    if first > 0 && text[first - 1] == b'\r' {
        return text.into();
    }
    let mut out = Vec::with_capacity(text.len() + text.len() / 32);
    let mut before = 0;
    for &byte in text {
        if byte == b'\n' && before != b'\r' {
            out.push(b'\r');
        }
        out.push(byte);
        before = byte;
    }
    out.into()
}

/// The headers, each with its continuation lines and final CRLF, and the body.
fn split(message: &[u8]) -> Result<(Vec<&[u8]>, &[u8]), Error> {
    let mut headers: Vec<&[u8]> = Vec::new();
    let (mut start, mut at) = (0, 0);
    loop {
        let rest = &message[at..];
        let end = rest.windows(2).position(|w| w == b"\r\n").map(|n| n + 2);
        if at > 0 && !matches!(rest.first(), Some(b' ' | b'\t')) {
            headers.push(&message[start..at]);
            start = at;
        }
        match end {
            // The empty line before the body.
            Some(2) if at > 0 => return Ok((headers, &rest[2..])),
            Some(n) => at += n,
            // Headers only.
            None if rest.is_empty() && at > 0 => return Ok((headers, rest)),
            None => return Err(Error::InvalidMessage),
        }
    }
}

fn name(header: &[u8]) -> Option<&str> {
    let colon = header.iter().position(|b| *b == b':')?;
    let name = header[..colon].trim_ascii_end();
    let valid = !name.is_empty() && name.iter().all(u8::is_ascii_graphic);
    std::str::from_utf8(name).ok().filter(|_| valid)
}

/// What follows the colon, without the blanks around it (folding included).
fn value(header: &[u8]) -> &[u8] {
    let colon = header.iter().position(|b| *b == b':');
    header[colon.map_or(0, |at| at + 1)..].trim_ascii()
}
