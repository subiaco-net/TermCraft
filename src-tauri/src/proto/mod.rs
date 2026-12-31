// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Gabriel Moreno and contributors
//! Terminal connections. Each protocol's `connect` opens the connection, then runs it in a task
//! that reports what happens as `Event`s and takes `Ctl` commands (write, resize, break, close).

pub mod local;
pub mod reticulum;
pub mod serial;
pub mod simple;
pub mod socks;
pub mod ssh;
pub mod telnet_parser;

use crate::json::str_at;
use crate::store::Store;
use anyhow::{Result, bail};
use futures::future::BoxFuture;
use parking_lot::Mutex;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::mpsc;

pub enum Event {
    /// Bytes for the screen.
    Data(Vec<u8>),
    /// A message for the user ("Tunnel through bastion established").
    Info(String),
    /// Connection details for the status bar (cipher, shell...).
    Status(Value),
    /// A login the user chose to save, after it worked: { username, password, target? }.
    Credentials(Value),
    Error(String),
    /// The connection ended (sent once, only after a successful connect).
    Close,
}

/// Output that may be on its way to the screen before the program has to wait. Without a limit a
/// program can be minutes ahead of the screen, and Ctrl+C seems to do nothing.
pub const FLOW_LIMIT: usize = 1024 * 1024;
const FLOW_PIECE: usize = FLOW_LIMIT / 8;

/// Where a connection sends its events. Output (`data`) waits while the screen is behind, if the
/// receiver gives back what it has shown (`flow`).
#[derive(Clone)]
pub struct EventTx {
    tx: mpsc::UnboundedSender<Event>,
    flow: Option<Arc<tokio::sync::Semaphore>>,
}

/// An event channel without a limit on output.
pub fn events() -> (EventTx, mpsc::UnboundedReceiver<Event>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (EventTx { tx, flow: None }, rx)
}

/// An event channel that holds back output: the receiver returns permits (bytes) once it is shown,
/// and closes the semaphore when nobody is watching any more.
pub fn events_with_flow() -> (EventTx, mpsc::UnboundedReceiver<Event>, Arc<tokio::sync::Semaphore>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let flow = Arc::new(tokio::sync::Semaphore::new(FLOW_LIMIT));
    (EventTx { tx, flow: Some(flow.clone()) }, rx, flow)
}

impl EventTx {
    #[allow(clippy::result_large_err)]
    pub fn send(&self, e: Event) -> Result<(), mpsc::error::SendError<Event>> {
        self.tx.send(e)
    }

    /// Large output goes in pieces. A piece must be far smaller than the limit: the screen reports in
    /// steps, so some of the limit can stay in use, and a piece that needed all of it would wait forever.
    pub async fn data(&self, d: Vec<u8>) {
        let Some(flow) = &self.flow else {
            let _ = self.tx.send(Event::Data(d));
            return;
        };
        for piece in d.chunks(FLOW_PIECE) {
            if let Ok(p) = flow.acquire_many(piece.len() as u32).await {
                p.forget();
            }
            let _ = self.tx.send(Event::Data(piece.to_vec()));
        }
    }

    /// `data` for reader threads.
    pub fn data_blocking(&self, d: Vec<u8>) {
        futures::executor::block_on(self.data(d));
    }
}

pub enum Ctl {
    Write(Vec<u8>),
    Resize(u16, u16),
    Break,
    Close,
}

/// A running connection.
#[derive(Clone)]
pub struct Conn {
    ctl: mpsc::UnboundedSender<Ctl>,
    pub username: String,
}

impl Conn {
    pub fn new(ctl: mpsc::UnboundedSender<Ctl>, username: String) -> Conn {
        Conn { ctl, username }
    }
    pub fn write(&self, data: Vec<u8>) {
        let _ = self.ctl.send(Ctl::Write(data));
    }
    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.ctl.send(Ctl::Resize(cols, rows));
    }
    pub fn send_break(&self) {
        let _ = self.ctl.send(Ctl::Break);
    }
    pub fn close(&self) {
        let _ = self.ctl.send(Ctl::Close);
    }
}

/// Asks the user something in the window (passwords, host keys...). Resolves to null on cancel.
pub type Prompt = Arc<dyn Fn(Value) -> BoxFuture<'static, Value> + Send + Sync>;

#[derive(Clone)]
pub struct Ctx {
    pub store: Arc<Mutex<Store>>,
    pub prompt: Prompt,
}

pub const PROTOCOLS: [&str; 8] = ["ssh2", "telnet", "raw", "rlogin", "serial", "local", "rnsh", "rntool"];

/// Open a TCP connection. "No route to host" can last a moment (Wi-Fi waking up, two network
/// connections to the same network), so that error is retried twice; others are reported at once.
pub async fn tcp_connect(host: &str, port: u16) -> Result<tokio::net::TcpStream> {
    let mut tries = 0;
    loop {
        match connect_any(host, port).await {
            Err(e) if e.kind() == std::io::ErrorKind::HostUnreachable && tries < 2 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            r => return r.map_err(connect_error),
        }
    }
}

/// Try a host's addresses, starting the next one when one fails or takes long (IPv6 that leads
/// nowhere must not keep IPv4 from being tried).
async fn connect_any(host: &str, port: u16) -> std::io::Result<tokio::net::TcpStream> {
    use futures::StreamExt;
    let (first, second): (Vec<_>, Vec<_>) = {
        let all: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
        let v6 = all.first().is_some_and(|a| a.is_ipv6());
        all.into_iter().partition(|a| a.is_ipv6() == v6)
    };
    // Alternate between the two address families.
    let mut order = Vec::new();
    let (mut a, mut b) = (first.into_iter(), second.into_iter());
    loop {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => order.extend(x.into_iter().chain(y)),
        }
    }
    let mut left = order.into_iter();
    let mut running = futures::stream::FuturesUnordered::new();
    let mut failed: Option<std::io::Error> = None;
    let mut start = true;
    loop {
        if start {
            if let Some(addr) = left.next() {
                running.push(tokio::net::TcpStream::connect(addr));
            } else if running.is_empty() {
                return Err(failed.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address found for the host")));
            }
        }
        start = tokio::select! {
            Some(r) = running.next() => match r {
                Ok(s) => return Ok(s),
                Err(e) => {
                    // "Refused" says more than "no route", which another address family often gives.
                    let vague = |e: &std::io::Error| matches!(e.kind(), std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable);
                    if failed.as_ref().is_none_or(|f| vague(f) && !vague(&e)) {
                        failed = Some(e);
                    }
                    true
                }
            },
            _ = tokio::time::sleep(std::time::Duration::from_millis(250)), if left.len() > 0 => true,
        };
    }
}

/// Explain a failed TCP connection. macOS answers "No route to host" when the user has not let an
/// app use the local network, which looks like a network fault.
fn connect_error(e: std::io::Error) -> anyhow::Error {
    if cfg!(target_os = "macos") && e.kind() == std::io::ErrorKind::HostUnreachable {
        return anyhow::anyhow!(
            "{e}. If other apps can reach this host, allow TermCraft in System Settings → Privacy & Security → Local Network, then reopen TermCraft"
        );
    }
    e.into()
}

/// Open a terminal connection for a resolved session.
pub async fn connect(session: Value, ctx: Ctx, cols: u16, rows: u16, ev: EventTx) -> Result<Conn> {
    match str_at(&session, &["protocol"]).as_str() {
        "ssh2" => ssh::open_shell(session, ctx, cols, rows, ev).await,
        "telnet" => simple::connect_telnet(&session, cols, rows, ev).await,
        "raw" => simple::connect_raw(&session, ev).await,
        "rlogin" => simple::connect_rlogin(&session, ev).await,
        "serial" => serial::connect(&session, ev).await,
        "local" => local::connect(&session, cols, rows, ev),
        "rnsh" | "rntool" => {
            let settings = ctx.store.lock().settings().clone();
            if settings["reticulum"]["enabled"] != true {
                bail!("Reticulum is turned off. Turn it on in Settings → General → Reticulum.");
            }
            if session["protocol"] == "rnsh" {
                reticulum::connect_rnsh(&session, &settings, cols, rows, ev)
            } else {
                reticulum::connect_tool(&session, &settings, cols, rows, ev)
            }
        }
        p => bail!("Unknown protocol {p}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn output_waits_for_the_screen() {
        let (ev, mut rx, flow) = events_with_flow();
        for _ in 0..16 {
            ev.data(vec![0; FLOW_LIMIT / 16]).await;
        }
        let wait = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(wait, ev.data(vec![0; 10])).await.is_err(), "held back");
        flow.add_permits(FLOW_LIMIT / 16);
        tokio::time::timeout(wait, ev.data(vec![0; 10])).await.expect("continues when some was drawn");
        flow.close();
        tokio::time::timeout(wait, ev.data(vec![0; FLOW_LIMIT * 2])).await.expect("a closed tab never blocks");
        let mut n = 0;
        while rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, 16 + 1 + 16);
    }

    #[tokio::test]
    async fn huge_output_never_gets_stuck() {
        // SSH can deliver 2 MB at once, while the page still holds back a report of just under 64 KB.
        let (ev, mut rx, flow) = events_with_flow();
        ev.data(vec![0; 65535]).await;
        let sender = tokio::spawn(async move { ev.data(vec![1; FLOW_LIMIT * 2]).await });
        let (mut got, mut drawn) = (0, 0);
        while got < 65535 + FLOW_LIMIT * 2 {
            let e = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("stuck");
            let Some(Event::Data(d)) = e else { panic!("ended early") };
            got += d.len();
            if d[0] == 1 {
                drawn += d.len(); // the first 65535 bytes are never reported
            }
            if drawn >= 65536 {
                flow.add_permits(std::mem::take(&mut drawn));
            }
        }
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn connects_when_only_one_address_family_answers() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tcp_connect("localhost", port).await.unwrap(); // ::1 is refused, 127.0.0.1 answers
        drop(l);
        assert!(tcp_connect("127.0.0.1", port).await.is_err());
    }
}
