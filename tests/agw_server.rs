#![cfg(feature = "agw")]
use agw::r#async::AGWServer;
use agw::{Call, Packet, Pid, Port};
use anyhow::{Result, ensure};
use rax25::{
    Callsign,
    r#async::{ConnectionBuilder, PortType},
};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn call(s: &str) -> Call {
    Call::from_bytes(s.as_bytes()).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XidTiming {
    Disabled,
    BeforeConnect,
    AfterConnect,
}

async fn exchange(
    binary: &std::path::Path,
    extended: bool,
    outgoing: bool,
    xid: XidTiming,
    kiss_port: u8,
) -> Result<()> {
    let kiss = TcpListener::bind("127.0.0.1:0").await?;
    let address = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let mut cmd = Command::new(binary);
    let capture = binary.parent().unwrap().join(format!(
        "agw-test-{}-{extended}-{outgoing}-{xid:?}-{kiss_port:?}.pcap",
        std::process::id()
    ));
    if xid != XidTiming::Disabled {
        cmd.arg("--xid");
    }
    if xid == XidTiming::AfterConnect {
        cmd.arg("--xid-after-connect");
    }
    cmd.arg("--capture").arg(&capture).args([
        "--tcp",
        &kiss.local_addr()?.to_string(),
        "--listen",
        &address.to_string(),
    ]);
    if extended {
        cmd.arg("-e");
    }
    let _process = Process(cmd.stdout(Stdio::null()).spawn()?);
    let (modem, _) = kiss.accept().await?;
    let socket = loop {
        match TcpStream::connect(address).await {
            Ok(socket) => break socket,
            Err(_) => sleep(Duration::from_millis(10)).await,
        }
    };
    let mut client = AGWServer::new(socket);
    let port = Port(kiss_port + 1);
    prepare(&mut client, address, port).await?;
    let native = async {
        let mut builder = ConnectionBuilder::new(Callsign::new("REMOTE")?, PortType::Tcp(modem))?
            .extended(Some(extended))
            .kiss_port(kiss_port)?;
        if xid != XidTiming::Disabled {
            builder = builder.xid(rax25::XidConfig::default());
        }
        let mut native = if outgoing {
            builder.accept().await?
        } else {
            builder.connect(Callsign::new("LOCAL")?).await?
        };
        native.write(&[0, 0xc0, 0xdb, 255]).await?.await?;
        ensure!(native.read().await? == [0, 0xc0, 0xdb, 255]);
        native.disconnect().await?;
        Ok::<_, anyhow::Error>(())
    };
    let application = async {
        if outgoing {
            client
                .send(&Packet::Connect {
                    port,
                    pid: Pid(0xf0),
                    src: call("LOCAL"),
                    dst: call("REMOTE"),
                })
                .await?;
        }
        let established = client.recv().await?;
        ensure!(
            matches!(
                (outgoing, &established),
                (true, Packet::ConnectionEstablished { port: reply_port, .. })
                    | (false, Packet::IncomingConnect { port: reply_port, .. }) if *reply_port == port
            ),
            "unexpected establishment (extended={extended}, outgoing={outgoing}, xid={xid:?}): {established:?}"
        );
        let data = match client.recv().await? {
            Packet::Data {
                port: reply_port,
                src,
                dst,
                data,
                ..
            } if reply_port == port && src == call("REMOTE") && dst == call("LOCAL") => data,
            reply => anyhow::bail!("unexpected connected data: {reply:?}"),
        };
        client
            .send(&Packet::Data {
                port,
                pid: Pid(0xf0),
                src: call("LOCAL"),
                dst: call("REMOTE"),
                data,
            })
            .await?;
        ensure!(
            matches!(client.recv().await?, Packet::Disconnect { port: reply_port, .. } if reply_port == port)
        );
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(native, application)?;
    check_capture(&capture, extended, xid)?;
    std::fs::remove_file(capture)?;
    Ok(())
}

fn check_capture(capture: &std::path::Path, extended: bool, xid: XidTiming) -> Result<()> {
    let bytes = std::fs::read(capture)?;
    ensure!(bytes.len() >= 24 && bytes[..4] == [0xd4, 0xc3, 0xb2, 0xa1]);
    let mut frames = Vec::new();
    let mut records = &bytes[24..];
    while !records.is_empty() {
        ensure!(records.len() >= 16, "truncated pcap record");
        let length = u32::from_le_bytes(records[8..12].try_into()?) as usize;
        ensure!(records.len() >= 16 + length, "truncated pcap frame");
        let frame = &records[16..16 + length];
        let packet = rax25::Packet::parse(frame, Some(extended))?;
        frames.push((rax25::Addr::parse(&frame[7..14])?, packet));
        records = &records[16 + length..];
    }
    for source in ["LOCAL", "REMOTE"] {
        ensure!(
            frames.iter().any(|(address, packet)| {
                address.callsign().call() == source
                    && matches!(packet.packet_type(), rax25::PacketType::Iframe(_))
            }),
            "missing captured data from {source}"
        );
    }
    let xid_frames: Vec<_> = frames
        .iter()
        .filter(|(_, packet)| matches!(packet.packet_type(), rax25::PacketType::Xid(_)))
        .collect();
    ensure!(
        xid_frames.len()
            == match xid {
                XidTiming::Disabled => 0,
                XidTiming::BeforeConnect => 4,
                XidTiming::AfterConnect => 2,
            },
        "unexpected XID exchange"
    );
    if xid == XidTiming::AfterConnect {
        ensure!(matches!(
            frames[0].1.packet_type(),
            rax25::PacketType::Sabm(_) | rax25::PacketType::Sabme(_)
        ));
        ensure!(matches!(
            frames[1].1.packet_type(),
            rax25::PacketType::Ua(_)
        ));
        ensure!(matches!(
            frames[2].1.packet_type(),
            rax25::PacketType::Xid(_)
        ));
    } else if xid == XidTiming::BeforeConnect {
        ensure!(matches!(
            frames[0].1.packet_type(),
            rax25::PacketType::Xid(_)
        ));
        ensure!(matches!(
            frames[1].1.packet_type(),
            rax25::PacketType::Xid(_)
        ));
    }
    for (_, packet) in xid_frames {
        ensure!(
            matches!(packet.packet_type(), rax25::PacketType::Xid(reply) if reply.parameters.is_some()),
            "missing XID parameters"
        );
    }
    Ok(())
}

async fn prepare(client: &mut AGWServer, address: std::net::SocketAddr, port: Port) -> Result<()> {
    let bytes = Packet::VersionQuery.serialize()?;
    client.get_mut().write_all(&bytes[..10]).await?;
    sleep(Duration::from_millis(10)).await;
    client.get_mut().write_all(&bytes[10..]).await?;
    ensure!(matches!(client.recv().await?, Packet::VersionReply { .. }));
    client.send(&Packet::VersionQuery).await?;
    ensure!(matches!(client.recv().await?, Packet::VersionReply { .. }));
    client.send(&Packet::PortInfoQuery).await?;
    ensure!(
        matches!(client.recv().await?, Packet::PortInfoReply(info) if info.count == 16 && info.ports.iter().map(|entry| entry.port).eq((1..=16).map(Port)))
    );
    client
        .send(&Packet::RegisterCallsign(port, call("LOCAL")))
        .await?;
    ensure!(matches!(
        client.recv().await?,
        Packet::RegisterCallsignReply { success: true, .. }
    ));
    let mut second = AGWServer::new(TcpStream::connect(address).await?);
    second
        .send(&Packet::RegisterCallsign(port, call("LOCAL")))
        .await?;
    ensure!(matches!(
        second.recv().await?,
        Packet::RegisterCallsignReply { success: false, .. }
    ));
    let other_port = Port(port.0 % 16 + 1);
    second
        .send(&Packet::RegisterCallsign(other_port, call("LOCAL")))
        .await?;
    ensure!(matches!(
        second.recv().await?,
        Packet::RegisterCallsignReply { port, success: true, .. } if port == other_port
    ));
    client
        .send(&Packet::UnregisterCallsign(port, call("LOCAL")))
        .await?;
    client.send(&Packet::VersionQuery).await?;
    let _ = client.recv().await?;
    second
        .send(&Packet::RegisterCallsign(port, call("LOCAL")))
        .await?;
    ensure!(matches!(
        second.recv().await?,
        Packet::RegisterCallsignReply { success: true, .. }
    ));
    second
        .send(&Packet::UnregisterCallsign(port, call("LOCAL")))
        .await?;
    second.send(&Packet::VersionQuery).await?;
    let _ = second.recv().await?;
    client
        .send(&Packet::RegisterCallsign(port, call("LOCAL")))
        .await?;
    ensure!(matches!(
        client.recv().await?,
        Packet::RegisterCallsignReply { success: true, .. }
    ));
    Ok(())
}

#[tokio::test]
async fn agw_incoming_and_outgoing_native_interop() -> Result<()> {
    let binary = std::path::Path::new(env!("CARGO_BIN_EXE_agw-kiss"));
    for extended in [false, true] {
        for outgoing in [false, true] {
            for xid in [
                XidTiming::Disabled,
                XidTiming::BeforeConnect,
                XidTiming::AfterConnect,
            ] {
                if xid == XidTiming::AfterConnect && !outgoing {
                    continue;
                }
                timeout(
                    Duration::from_secs(15),
                    exchange(binary, extended, outgoing, xid, 0),
                )
                .await??;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn agw_maps_wire_port_to_kiss_port() -> Result<()> {
    let binary = std::path::Path::new(env!("CARGO_BIN_EXE_agw-kiss"));
    timeout(
        Duration::from_secs(15),
        exchange(binary, false, true, XidTiming::Disabled, 12),
    )
    .await??;
    Ok(())
}
