//! Query advertised XID capabilities without establishing an AX.25 link.
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use rax25::{
    Callsign, CommandResponse, Packet, PacketType, PollFinal, Xid, r#async::connect_kiss_endpoint,
    kiss_encapsulate,
};
use tokio::io::{AsyncRead, AsyncWrite};

#[path = "support/probe.rs"]
mod probe_support;
use probe_support::{exchange, positive_duration, response_packet};

#[derive(Debug, Parser)]
struct Opt {
    /// KISS endpoint: `tcp://host:port` or `serial:///dev/ttyUSB0`.
    #[arg(short = 'p')]
    port: String,
    /// Local callsign and SSID.
    #[arg(short = 's')]
    src: String,
    /// Per-attempt and initial connection timeout (nonzero).
    #[arg(long, default_value = "3s", value_parser = positive_duration)]
    timeout: Duration,
    /// Number of retransmissions after the initial query.
    #[arg(long, default_value_t = 3)]
    retries: u32,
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
    let xid = probe(&mut port, &src, &dst, opt.timeout, opt.retries).await?;
    println!("{}", report(&dst, &xid));
    Ok(())
}

fn response(frame: &[u8], local: &Callsign, peer: &Callsign) -> Result<Option<Xid>> {
    let Some(packet) = response_packet(frame, local, peer, &[0xaf, 0x0f, 0x87]) else {
        return Ok(None);
    };
    match packet.packet_type() {
        PacketType::Xid(xid) if xid.poll.is_set() => Ok(Some(xid.clone())),
        PacketType::Dm(_) => bail!("peer returned DM (disconnected mode)"),
        PacketType::Frmr(_) => bail!("peer returned FRMR (frame reject)"),
        _ => Ok(None),
    }
}

async fn probe<T: AsyncRead + AsyncWrite + Unpin>(
    port: &mut T,
    local: &Callsign,
    peer: &Callsign,
    timeout: Duration,
    retries: u32,
) -> Result<Xid> {
    let query = kiss_encapsulate(
        0,
        &Packet::xid(
            local.clone(),
            peer.clone(),
            CommandResponse::Command,
            PollFinal::Set,
            None,
        )
        .serialize_with_linux_extended_hint(false),
    );
    exchange(port, &query, "XID", timeout, retries, |frame| {
        response(frame, local, peer)
    })
    .await
}

fn flags(value: Option<u32>, width: usize, names: &[(u32, &str)]) -> String {
    value.map_or_else(
        || "omitted".into(),
        |bits| {
            let labels: Vec<_> = names
                .iter()
                .filter(|(mask, _)| bits & mask != 0)
                .map(|(_, name)| *name)
                .collect();
            format!("0x{bits:0width$x} [{}]", labels.join(", "))
        },
    )
}

fn report(peer: &Callsign, xid: &Xid) -> String {
    let Some(p) = &xid.parameters else {
        return format!(
            "{} advertised XID: no information field (no parameters supplied)",
            peer.call()
        );
    };
    let classes = flags(
        p.classes.map(u32::from),
        4,
        &[(1, "ABM"), (0x20, "half duplex"), (0x40, "full duplex")],
    );
    let functions = flags(
        p.optional_functions,
        6,
        &[
            (2, "REJ"),
            (4, "SREJ"),
            (0x80, "extended addressing"),
            (0x400, "modulo-8"),
            (0x800, "modulo-128"),
            (0x2000, "TEST"),
            (0x8000, "16-bit FCS"),
            (0x2_0000, "synchronous transmit"),
            (0x20_0000, "multi-frame SREJ"),
            (0x40_0000, "segmenter"),
        ],
    );
    let size = p.receive_length_bits.map_or_else(
        || "omitted".into(),
        |n| format!("{n} bits ({} whole bytes)", n / 8),
    );
    let number = |n: Option<u32>| n.map_or_else(|| "omitted".into(), |n| n.to_string());
    format!(
        "{} advertised XID (not negotiated):\nClasses: {classes}\nOptional functions: {functions}\nReceive size: {size}\nReceive window: {}\nAcknowledgement timer (ms): {}\nRetries: {}\nOmitted parameters are not inferred. Explicit zero-length fields/groups use the codec's AX.25 defaults.",
        peer.call(),
        number(p.receive_window.map(u32::from)),
        number(p.acknowledgement_timer_ms),
        number(p.retries.map(u32::from))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use probe_support::{Decoder, FEND, MAX_FRAME};
    use rax25::xid::XidParameters;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    const FESC: u8 = 0xdb;

    fn addresses() -> (Callsign, Callsign) {
        (
            Callsign::new("LOCAL-1").unwrap(),
            Callsign::new("PEER-2").unwrap(),
        )
    }
    async fn query(server: &mut DuplexStream) {
        let (local, peer) = addresses();
        let expected = kiss_encapsulate(
            0,
            &Packet::xid(local, peer, CommandResponse::Command, PollFinal::Set, None)
                .serialize_with_linux_extended_hint(false),
        );
        let mut actual = vec![0; expected.len()];
        server.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected.as_ref()); // Only an information-free XID, never SABM.
    }
    fn reply(parameters: Option<XidParameters>) -> Vec<u8> {
        let (local, peer) = addresses();
        Packet::xid(
            peer,
            local,
            CommandResponse::Response,
            PollFinal::Set,
            parameters,
        )
        .serialize_with_linux_extended_hint(false)
    }

    async fn run(client: &mut DuplexStream, milliseconds: u64, retries: u32) -> Result<Xid> {
        let (local, peer) = addresses();
        let timeout = Duration::from_millis(milliseconds);
        tokio::time::timeout(
            Duration::from_secs(1),
            probe(client, &local, &peer, timeout, retries),
        )
        .await
        .expect("probe exceeded outer deadline")
    }

    #[test]
    fn cli_and_advertised_output() {
        assert!(Opt::try_parse_from(["probe", "-s", "LOCAL", "PEER"]).is_err());
        let args = "probe -p tcp://localhost:1 -s LOCAL PEER";
        let opt = Opt::try_parse_from(args.split_whitespace()).unwrap();
        assert!(positive_duration("0").is_err());
        assert_eq!(opt.timeout, Duration::from_secs(3));
        assert_eq!(opt.retries, 3);
        let (_, peer) = addresses();
        let mut xid = Xid {
            poll: PollFinal::Set,
            parameters: None,
        };
        assert!(report(&peer, &xid).contains("no information field"));
        xid.parameters = Some(XidParameters {
            classes: Some(0x21),
            optional_functions: Some(0x800),
            ..XidParameters::default()
        });
        let output = report(&peer, &xid);
        for text in "advertised|not negotiated|0x0021|half duplex|0x000800|modulo-128|Receive size: omitted|Retries: omitted".split('|') {
            assert!(output.contains(text), "{output}");
        }
    }

    #[tokio::test]
    async fn filters_and_decodes_split_escaped_shared_frames() {
        let (mut client, mut server) = duplex(2048);
        let task = tokio::spawn(async move {
            query(&mut server).await;
            let (local, peer) = addresses();
            let other = Callsign::new("OTHER").unwrap();
            let mut wire = vec![9, FEND, FEND, 0, FESC, 7, FEND, 0, FESC, FEND];
            for packet in [
                Packet::xid(
                    other.clone(),
                    local.clone(),
                    CommandResponse::Response,
                    PollFinal::Set,
                    None,
                ),
                Packet::xid(
                    peer.clone(),
                    other,
                    CommandResponse::Response,
                    PollFinal::Set,
                    None,
                ),
                Packet::xid(
                    peer.clone(),
                    local.clone(),
                    CommandResponse::Command,
                    PollFinal::Set,
                    None,
                ),
                Packet::xid(
                    peer.clone(),
                    local.clone(),
                    CommandResponse::Response,
                    PollFinal::Clear,
                    None,
                ),
            ] {
                wire.extend_from_slice(
                    &kiss_encapsulate(0, &packet.serialize_with_linux_extended_hint(false))[1..],
                );
            }
            let mut nondata = kiss_encapsulate(0, &reply(None));
            nondata[1] = 1;
            wire.extend(nondata);
            let parameters = XidParameters {
                receive_length_bits: Some(0xc0db),
                retries: Some(7),
                ..XidParameters::default()
            };
            wire.extend_from_slice(&kiss_encapsulate(0, &reply(Some(parameters)))[1..]);
            for byte in wire {
                server.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let xid = run(&mut client, 500, 0).await.unwrap();
        assert_eq!(xid.parameters.unwrap().receive_length_bits, Some(0xc0db));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn retries_are_retransmissions() {
        let (mut client, mut server) = duplex(1024);
        let task = tokio::spawn(async move {
            for _ in 0..3 {
                query(&mut server).await;
            }
            server
                .write_all(&kiss_encapsulate(0, &reply(None)))
                .await
                .unwrap();
        });
        assert!(run(&mut client, 20, 2).await.unwrap().parameters.is_none());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn eof_and_peer_rejections_are_not_retried() {
        for control in [None, Some(0x1f), Some(0x97)] {
            let (mut client, mut server) = duplex(1024);
            let task = tokio::spawn(async move {
                query(&mut server).await;
                if let Some(control) = control {
                    let mut raw = reply(None);
                    raw[14] = control;
                    server.write_all(&kiss_encapsulate(0, &raw)).await.unwrap();
                }
            });
            let error = run(&mut client, 5000, 3).await.unwrap_err();
            assert!(error.to_string().contains(match control {
                None => "EOF",
                Some(0x1f) => "DM",
                _ => "FRMR",
            }));
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn timeout_bounds_reads_and_blocked_writes() {
        for capacity in [1, 1024] {
            let (mut client, _server) = duplex(capacity);
            let error = run(&mut client, 10, 0).await.unwrap_err();
            assert!(error.to_string().contains("after 1 attempts"));
        }
    }

    #[test]
    fn malformed_frames_are_bounded_and_safe() {
        let mut decoder = Decoder::default();
        decoder.push(FEND);
        for _ in 0..MAX_FRAME + 100 {
            decoder.push(1);
            assert!(decoder.frame.len() <= MAX_FRAME);
        }
        decoder.push(FEND);
        assert_eq!(decoder.push(0), None);
        assert_eq!(decoder.push(FEND), Some(vec![0]));
        let (local, peer) = addresses();
        let raw = Packet::xid(
            peer.clone(),
            local.clone(),
            CommandResponse::Response,
            PollFinal::Set,
            None,
        )
        .serialize_with_linux_extended_hint(false);
        for length in 0..raw.len() {
            assert!(
                response(&[&[0], &raw[..length]].concat(), &local, &peer)
                    .unwrap()
                    .is_none()
            );
        }
        for control in 0..=255 {
            let mut malformed = raw.clone();
            malformed[13] &= !1;
            malformed[14] = control;
            assert!(
                response(&[&[0], malformed.as_slice()].concat(), &local, &peer)
                    .unwrap()
                    .is_none()
            );
        }
    }
}
