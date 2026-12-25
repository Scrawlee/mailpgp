//! `cargo run --example seal -- someone@proton.me < message.eml > sealed.eml`

use std::io::{Read, Write};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let recipient = std::env::args().nth(1).ok_or("which recipient?")?;
    let mut message = Vec::new();
    std::io::stdin().read_to_end(&mut message)?;
    let mail = mailpgp::Sealer::new()?.seal(&message, &recipient).await?;
    eprintln!("{}", mail.status);
    std::io::stdout().write_all(&mail.message)?;
    Ok(())
}
