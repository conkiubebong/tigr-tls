// Reference timings for rustls (ring provider) on this machine: in-memory handshakes and record throughput.
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::io::{BufReader, Read, Write};
use std::sync::Arc;
use std::time::Instant;

fn certs(path: &str) -> Vec<CertificateDer<'static>> {
    rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(path).unwrap())).collect::<Result<_, _>>().unwrap()
}
fn key(path: &str) -> PrivateKeyDer<'static> {
    rustls_pemfile::private_key(&mut BufReader::new(std::fs::File::open(path).unwrap())).unwrap().unwrap()
}

fn transfer(from: &mut dyn FnMut(&mut Vec<u8>) -> usize, to: &mut dyn FnMut(&[u8])) -> usize {
    let mut buf = Vec::new();
    let n = from(&mut buf);
    if n > 0 {
        to(&buf);
    }
    n
}

fn pump(c: &mut ClientConnection, s: &mut ServerConnection) {
    loop {
        let mut moved = 0;
        moved += transfer(&mut |b| c.write_tls(b).unwrap(), &mut |d| {
            let mut r = d;
            while !r.is_empty() {
                s.read_tls(&mut r).unwrap();
                s.process_new_packets().unwrap();
            }
        });
        moved += transfer(&mut |b| s.write_tls(b).unwrap(), &mut |d| {
            let mut r = d;
            while !r.is_empty() {
                c.read_tls(&mut r).unwrap();
                c.process_new_packets().unwrap();
            }
        });
        if moved == 0 {
            break;
        }
    }
}

fn main() {
    let fx = std::env::args().nth(1).unwrap();
    let mut roots = RootCertStore::empty();
    for c in certs(&format!("{}/ca_p256.pem", fx)) {
        roots.add(c).unwrap();
    }
    let suites: Vec<(&str, rustls::SupportedCipherSuite)> = vec![
        ("TLS13_CHACHA20_POLY1305_SHA256", rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256),
        ("TLS13_AES_128_GCM_SHA256", rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256),
        ("TLS13_AES_256_GCM_SHA384", rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384),
    ];
    for (name, suite) in suites {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![suite];
        let provider = Arc::new(provider);
        let scfg = Arc::new(
            ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
                .with_no_client_auth()
                .with_single_cert(certs(&format!("{}/server_p256.pem", fx)), key(&format!("{}/server_p256.key", fx))).unwrap(),
        );
        let ccfg = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let n = 300;
        let t0 = Instant::now();
        for _ in 0..n {
            let mut c = ClientConnection::new(ccfg.clone(), ServerName::try_from("localhost".to_string()).unwrap()).unwrap();
            let mut s = ServerConnection::new(scfg.clone()).unwrap();
            pump(&mut c, &mut s);
            assert!(!c.is_handshaking());
        }
        let per = t0.elapsed().as_secs_f64() * 1000.0 / n as f64;
        println!("rustls handshake | P-256 certificate, X25519 (or hybrid), {} | {:.2} ms (client and server)", name, per);
        let mut c = ClientConnection::new(ccfg.clone(), ServerName::try_from("localhost".to_string()).unwrap()).unwrap();
        let mut s = ServerConnection::new(scfg.clone()).unwrap();
        pump(&mut c, &mut s);
        let chunk = vec![7u8; 16384];
        let total = 256usize << 20;
        let mut sent = 0;
        let mut sink = vec![0u8; 65536];
        let t1 = Instant::now();
        while sent < total {
            c.writer().write_all(&chunk).unwrap();
            sent += chunk.len();
            pump(&mut c, &mut s);
            while let Ok(n) = s.reader().read(&mut sink) {
                if n == 0 {
                    break;
                }
            }
        }
        let el = t1.elapsed().as_secs_f64();
        println!("rustls record | {} | {:.0} MB/s ({} MiB, seal + open)", name, total as f64 / el / 1e6, total >> 20);
    }
}