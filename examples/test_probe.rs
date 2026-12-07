//! Probe a peer with an AX.25 TEST command without establishing a link.
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use rax25::{
    Callsign, CommandResponse, Packet, PacketType, PollFinal, r#async::connect_kiss_endpoint,
    kiss_encapsulate,
};
use tokio::io::{AsyncRead, AsyncWrite};

#[path = "support/probe.rs"]
mod probe_support;
use probe_support::{exchange, positive_duration, response_packet};

#[derive(Debug, Parser)]
struct Opt {
    /// KISS endpoint, either `tcp://host:port` or `serial:///dev/ttyUSB0`.
    #[arg(short = 'p')]
    port: String,
    /// Local callsign and SSID.
    #[arg(short = 's')]
    src: String,
    /// Per-attempt and initial connection timeout (nonzero).
    #[arg(long, default_value = "3s", value_parser = positive_duration)]
    timeout: Duration,
    /// Number of retransmissions after the initial TEST command.
    #[arg(long, default_value_t = 3)]
    retries: u32,
    /// Text to put in the TEST information field.
    #[arg(long, default_value = "rax25 TEST")]
    payload: String,
    /// Destination callsign and SSID.
    dst: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let opt = Opt::parse();
    let (src, dst) = (Callsign::new(&opt.src)?, Callsign::new(&opt.dst)?);
    let mut port = tokio::time::timeout(opt.timeout, connect_kiss_endpoint(&opt.port))
        .await
        .context("KISS connection timed out")??;
    let len = probe(
        &mut port,
        &src,
        &dst,
        opt.payload.as_bytes(),
        opt.timeout,
        opt.retries,
    )
    .await?;
    if len == 0 {
        println!(
            "{} replied to TEST with an empty information field",
            dst.call()
        );
    } else {
        println!("{} echoed {len} bytes in its TEST response", dst.call());
    }
    Ok(())
}

async fn probe<T: AsyncRead + AsyncWrite + Unpin>(
    port: &mut T,
    local: &Callsign,
    peer: &Callsign,
    payload: &[u8],
    timeout: Duration,
    retries: u32,
) -> Result<usize> {
    let packet = Packet::test(
        local.clone(),
        peer.clone(),
        CommandResponse::Command,
        PollFinal::Set,
        payload,
    );
    let query = kiss_encapsulate(0, &packet.serialize_with_linux_extended_hint(false));
    exchange(port, &query, "TEST", timeout, retries, |frame| {
        if frame.first() != Some(&0) {
            return Ok(None);
        }
        let Some(packet) = response_packet(frame, local, peer, &[0xe3, 0x0f, 0x87]) else {
            return Ok(None);
        };
        match packet.packet_type() {
            PacketType::Test(test)
                if test.poll.is_set() && (test.payload.is_empty() || test.payload == payload) =>
            {
                Ok(Some(test.payload.len()))
            }
            PacketType::Dm(_) => bail!("peer returned DM (disconnected mode)"),
            PacketType::Frmr(_) => bail!("peer returned FRMR (frame reject)"),
            _ => Ok(None),
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn sends_test_and_accepts_echo_or_empty_response() -> Result<()> {
        let local = Callsign::new("LOCAL-1")?;
        let peer = Callsign::new("PEER-2")?;
        let payload = [0xc0, 0xdb];
        for echoed in [payload.as_slice(), &[]] {
            let (mut client, mut modem) = duplex(256);
            let modem = async {
                let mut query = [0; 22];
                modem.read_exact(&mut query).await?;
                assert_eq!(&query[16..], &[0xf3, 0xdb, 0xdc, 0xdb, 0xdd, 0xc0]);
                let command = Packet::parse(&rax25::unescape(&query[2..21])?, Some(false))?;
                assert!(command.command_response() && !command.command_response_src());

                for data in [b"wrong".as_slice(), echoed] {
                    let reply = Packet::test(
                        peer.clone(),
                        local.clone(),
                        CommandResponse::Response,
                        PollFinal::Set,
                        data,
                    );
                    modem
                        .write_all(&kiss_encapsulate(
                            0,
                            &reply.serialize_with_linux_extended_hint(false),
                        ))
                        .await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let test = probe(
                &mut client,
                &local,
                &peer,
                &payload,
                Duration::from_secs(1),
                0,
            );
            let (len, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::try_join!(test, modem)
            })
            .await??;
            assert_eq!(len, echoed.len());
        }
        Ok(())
    }
}
