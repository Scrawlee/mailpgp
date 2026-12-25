//! mailpgp as WebAssembly, for the npm package and the Go module.
//!
//! The caller writes its input at the address `mailpgp_alloc` returns: parts, each
//! after its length in 4 bytes (little endian). The other functions take it
//! over and return the address and length of their answer, packed in one
//! integer, to be given back to `mailpgp_free`. An answer starts with a byte: 0, then
//! the result, or 1, then the code of an error, a space and its message.

use mailpgp::{Config, Directory, Error, Key, Request, Step};
use serde_json::json;
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Default)]
struct State {
    directory: Directory,
    /// Requests the caller is making.
    pending: HashMap<u32, Request>,
    last: u32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

/// The DNS and key servers; empty: the usual one.
fn configure(parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let mut config = Config::default();
    if !parts[0].is_empty() {
        config.dns_server = text(parts[0]);
    }
    if !parts[1].is_empty() {
        config.key_server = text(parts[1]);
    }
    STATE.with_borrow_mut(|state| state.directory = Directory::new(config));
    Ok(Vec::new())
}

/// An address. Returns JSON: a request to make (`id`, `url`, `accept`), a
/// `key`, or the `status` that says why there is none.
fn next(parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
    STATE.with_borrow_mut(|state| {
        let step = match state.directory.next(&text(parts[0]))? {
            Step::Found(key) => json!({ "key": key.to_armored()? }),
            Step::Missing(status) => json!({ "status": status.as_str() }),
            Step::Fetch(request) => {
                state.last = state.last.wrapping_add(1);
                let step =
                    json!({ "id": state.last, "url": request.url, "accept": request.accept });
                state.pending.insert(state.last, request);
                step
            }
        };
        Ok(step.to_string().into_bytes())
    })
}

/// The id of a request, the HTTP status of its response and the body. No
/// status: there was no response. `-`: the caller gave up, which says nothing
/// about the server.
fn answer(parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
    STATE.with_borrow_mut(|state| {
        let request = text(parts[0])
            .parse()
            .ok()
            .and_then(|id: u32| state.pending.remove(&id));
        if let Some(request) = request
            && parts[1] != b"-"
        {
            let status = text(parts[1]).parse().ok();
            state
                .directory
                .answer(&request, status.map(|status| (status, parts[2])));
        }
        Ok(Vec::new())
    })
}

/// A key and a message. Returns the message, encrypted.
fn seal(parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
    mailpgp::seal_message(parts[1], &Key::from_armored(&text(parts[0]))?)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[unsafe(no_mangle)]
pub extern "C" fn mailpgp_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
}

/// # Safety
/// `ptr` and `len` are those of an answer, or come from `mailpgp_alloc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mailpgp_free(ptr: *mut u8, len: usize) {
    // SAFETY: the caller gives back a boxed slice of this length, once.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
}

macro_rules! export {
    ($($name:ident = $run:ident, $parts:literal;)*) => {$(
        /// # Safety
        /// `ptr` and `len` come from `mailpgp_alloc`, and are not used again.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ptr: *mut u8, len: usize) -> u64 {
            // SAFETY: `mailpgp_alloc` made this boxed slice, and the caller gives it up.
            let input = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
            let mut rest = &input[..];
            let parts = [(); $parts].map(|()| {
                let (len, after) = rest.split_first_chunk().expect("a length");
                let (part, after) = after.split_at(u32::from_le_bytes(*len) as usize);
                rest = after;
                part
            });
            give($run(&parts))
        }
    )*};
}

export! {
    mailpgp_configure = configure, 2;
    mailpgp_next = next, 1;
    mailpgp_answer = answer, 3;
    mailpgp_seal = seal, 2;
}

fn give(result: Result<Vec<u8>, Error>) -> u64 {
    let mut out = Vec::new();
    match result {
        Ok(bytes) => {
            out.reserve_exact(bytes.len() + 1);
            out.push(0);
            out.extend_from_slice(&bytes);
        }
        Err(e) => {
            out.push(1);
            out.extend_from_slice(format!("{} {e}", e.code()).as_bytes());
        }
    }
    let out = out.into_boxed_slice();
    let len = out.len() as u64;
    (Box::into_raw(out).cast::<u8>() as u64) << 32 | len
}
