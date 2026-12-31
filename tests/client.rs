//! The TLS library's client, against a server that uses another TLS library.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

const BODY_SIZE: usize = 100_000;

fn file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("server")
        .join(name)
}

/// Serves connections, one after the other, until the test ends.
fn serve(version: &'static SupportedProtocolVersion) -> u16 {
    let chain = CertificateDer::from_pem_file(file("server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(file("server.key")).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![chain], key)
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let connection = ServerConnection::new(config.clone()).unwrap();
            respond(StreamOwned::new(connection, stream.unwrap()));
        }
    });
    port
}

/// Sends a body that ends with the connection, which `/cut` closes without saying so.
fn respond(mut stream: StreamOwned<ServerConnection, std::net::TcpStream>) {
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        // A client that does not trust the server leaves.
        if stream.read_exact(&mut byte).is_err() {
            return;
        }
        request.push(byte[0]);
    }
    stream.write_all(&vec![1; BODY_SIZE]).unwrap();
    if !request.starts_with(b"GET /cut ") {
        stream.conn.send_close_notify();
    }
    stream.flush().unwrap();
}

fn fetch(port: u16, asked: &[&str]) -> String {
    let root = std::fs::read_to_string(file("root.pem")).unwrap();
    let ran = Command::new("faun")
        .args(["run", "client.fn", "--", &port.to_string(), &root])
        .args(asked)
        .output()
        .unwrap();
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8(ran.stdout).unwrap()
}

#[test]
fn client_trusts_only_named_server() {
    let port = serve(&rustls::version::TLS13);
    assert_eq!(
        fetch(
            port,
            &["localhost", "/", "example.org", "/", "localhost", "/cut"]
        ),
        format!(
            "{BODY_SIZE} {BODY_SIZE}\n\
             Failed(UntrustedCertificate(WrongName))\n\
             Failed(Truncated)\n"
        )
    );
}

#[test]
fn client_rejects_older_version() {
    let port = serve(&rustls::version::TLS12);
    assert_eq!(
        fetch(port, &["localhost", "/"]),
        "Failed(Alerted(ProtocolVersion))\n"
    );
}
