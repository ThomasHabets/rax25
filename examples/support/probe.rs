use std::time::Duration;

use anyhow::{Context, Result, bail};
use rax25::{Addr, Callsign, Packet, parse_duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) const FEND: u8 = 0xc0;
pub(super) const MAX_FRAME: usize = 65_536;

pub(super) fn positive_duration(value: &str) -> Result<Duration> {
    let duration = parse_duration(value)?;
    anyhow::ensure!(!duration.is_zero(), "timeout must be nonzero");
    Ok(duration)
}

#[derive(Default)]
pub(super) struct Decoder {
    pub(super) frame: Vec<u8>,
    active: bool,
}

impl Decoder {
    pub(super) fn push(&mut self, byte: u8) -> Option<Vec<u8>> {
        if byte == FEND {
            let previous = self.active.then(|| std::mem::take(&mut self.frame));
            self.frame.clear();
            self.active = true; // A delimiter also starts the next frame.
            return rax25::unescape(&previous?).ok();
        }
        if self.active {
            if self.frame.len() == MAX_FRAME {
                self.frame.clear();
                self.active = false; // Discard oversized frames until FEND.
            } else {
                self.frame.push(byte);
            }
        }
        None
    }
}

pub(super) fn response_packet(
    frame: &[u8],
    local: &Callsign,
    peer: &Callsign,
    controls: &[u8],
) -> Option<Packet> {
    let (&command, raw) = frame.split_first()?;
    if command & 0x0f != 0 || raw.len() < 15 {
        return None;
    }
    let (Ok(dst), Ok(src)) = (Addr::parse(&raw[..7]), Addr::parse(&raw[7..14])) else {
        return None;
    };
    if dst.callsign() != local
        || src.callsign() != peer
        || raw[6] & 0x81 != 0 // Destination is not final, and C=0 for responses.
        || raw[13] & 0x80 == 0
    {
        return None;
    }
    // Validate the complete address chain before using the library parser.
    let mut pos = 14;
    while raw[pos - 1] & 1 == 0 {
        let address = raw.get(pos..pos + 7)?;
        if Addr::parse(address).is_err() {
            return None;
        }
        pos += 7;
    }
    let control = raw.get(pos)?;
    if !controls.contains(&(control & !0x10)) {
        return None;
    }
    Packet::parse(raw, Some(false)).ok()
}

pub(super) async fn exchange<T, R>(
    port: &mut T,
    query: &[u8],
    name: &str,
    timeout: Duration,
    retries: u32,
    response: impl Fn(&[u8]) -> Result<Option<R>>,
) -> Result<R>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    anyhow::ensure!(!timeout.is_zero(), "timeout must be nonzero");
    let mut decoder = Decoder::default();
    for attempt in 0..=retries {
        let result = tokio::time::timeout(timeout, async {
            port.write_all(query)
                .await
                .with_context(|| format!("writing {name} query"))?;
            port.flush()
                .await
                .with_context(|| format!("flushing {name} query"))?;
            let mut buffer = [0; 1024];
            loop {
                let count = port
                    .read(&mut buffer)
                    .await
                    .context("reading KISS endpoint")?;
                anyhow::ensure!(count != 0, "KISS endpoint closed (EOF)");
                for &byte in &buffer[..count] {
                    if let Some(frame) = decoder.push(byte)
                        && let Some(reply) = response(&frame)?
                    {
                        return Ok(reply);
                    }
                }
            }
        })
        .await;
        match result {
            Ok(result) => return result,
            Err(_) if attempt < retries => {}
            Err(_) => bail!("{name} timed out after {} attempts", u64::from(retries) + 1),
        }
    }
    unreachable!("the last attempt always returns")
}
