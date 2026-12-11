// Echo server over TLS (rustls) used to test the Tigr client.
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use std::io::{BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

fn certs(path: &str) -> Vec<CertificateDer<'static>> {
    rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(path).unwrap()))
        .collect::<Result<_, _>>()
        .unwrap()
}

fn key(path: &str) -> PrivateKeyDer<'static> {
    rustls_pemfile::private_key(&mut BufReader::new(std::fs::File::open(path).unwrap()))
        .unwrap()
        .unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |name: &str, default: &str| -> String {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned().unwrap_or(default.to_string())
    };
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = if get("--maxver", "13") == "12" {
        vec![&rustls::version::TLS12]
    } else {
        vec![&rustls::version::TLS13]
    };
    let builder = ServerConfig::builder_with_protocol_versions(&versions);
    let mut cfg = if get("--clientauth", "").is_empty() {
        builder.with_no_client_auth().with_single_cert(certs(&get("--cert", "")), key(&get("--key", ""))).unwrap()
    } else {
        let mut roots = RootCertStore::empty();
        for c in certs(&get("--clientauth", "")) {
            roots.add(c).unwrap();
        }
        let v = WebPkiClientVerifier::builder(Arc::new(roots)).build().unwrap();
        builder.with_client_cert_verifier(v).with_single_cert(certs(&get("--cert", "")), key(&get("--key", ""))).unwrap()
    };
    let alpn = get("--alpn", "");
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.split(',').map(|s| s.as_bytes().to_vec()).collect();
    }
    let cfg = Arc::new(cfg);
    let ln = TcpListener::bind(get("--addr", "127.0.0.1:0")).unwrap();
    let port = ln.local_addr().unwrap().port();
    std::fs::write(get("--portfile", "port.txt"), port.to_string()).unwrap();
    println!("LISTENING {}", port);
    let count: usize = get("--count", "1").parse().unwrap();
    for _ in 0..count {
        let (mut tcp, _) = ln.accept().unwrap();
        let mut conn = ServerConnection::new(cfg.clone()).unwrap();
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut tcp) {
                println!("HSFAIL {}", e);
                break;
            }
        }
        if conn.is_handshaking() {
            continue;
        }
        println!(
            "OK version={:?} suite={:?} alpn={} sni={} peercerts={}",
            conn.protocol_version().unwrap(),
            conn.negotiated_cipher_suite().unwrap().suite(),
            conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).to_string()).unwrap_or_default(),
            conn.server_name().unwrap_or(""),
            conn.peer_certificates().map(|c| c.len()).unwrap_or(0)
        );
        let mut total = 0usize;
        let mut buf = vec![0u8; 16384];
        loop {
            let r = {
                let mut s = rustls::Stream::new(&mut conn, &mut tcp);
                match s.read(&mut buf) {
                    Ok(0) => Ok(0),
                    Ok(n) => s.write_all(&buf[..n]).map(|_| n),
                    Err(e) => Err(e),
                }
            };
            match r {
                Ok(0) => {
                    println!("SERVED clean bytes {}", total);
                    break;
                }
                Ok(n) => total += n,
                Err(e) => {
                    println!("SERVED error {} bytes {}", e, total);
                    break;
                }
            }
        }
        conn.send_close_notify();
        let _ = conn.complete_io(&mut tcp);
    }
}