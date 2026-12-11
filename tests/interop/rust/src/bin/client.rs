// TLS client (rustls) used to test the Tigr server.
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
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

fn pattern(n: usize, salt: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + salt + (i >> 8)) as u8).collect()
}

fn once(addr: &str, cfg: Arc<ClientConfig>, sni: &str, n: usize, label: &str, want_resume: bool) -> i32 {
    let mut tcp = TcpStream::connect(addr).unwrap();
    let name = ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = ClientConnection::new(cfg, name).unwrap();
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut tcp) {
            println!("HSFAIL {}", e);
            return 3;
        }
    }
    let kind = conn.handshake_kind();
    println!(
        "OK {} version={:?} suite={:?} alpn={} kind={:?}",
        label,
        conn.protocol_version().unwrap(),
        conn.negotiated_cipher_suite().unwrap().suite(),
        conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).to_string()).unwrap_or_default(),
        kind
    );
    let data = pattern(n, 1);
    let mut got = vec![0u8; n];
    {
        let mut s = rustls::Stream::new(&mut conn, &mut tcp);
        if let Err(e) = s.write_all(&data) {
            println!("FAIL write {}", e);
            return 2;
        }
        if let Err(e) = s.read_exact(&mut got) {
            println!("FAIL read {}", e);
            return 2;
        }
    }
    if got != data {
        println!("FAIL echo mismatch");
        return 2;
    }
    println!("ECHO ok {}", n);
    if want_resume && format!("{:?}", kind) != "Some(Resumed)" {
        println!("FAIL did not resume");
        return 5;
    }
    conn.send_close_notify();
    let _ = conn.complete_io(&mut tcp);
    let mut rest = Vec::new();
    let r = {
        let mut s = rustls::Stream::new(&mut conn, &mut tcp);
        s.read_to_end(&mut rest)
    };
    match r {
        Ok(_) if rest.is_empty() => println!("CLOSE clean"),
        _ => println!("CLOSE unclean"),
    }
    0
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
    let mut roots = RootCertStore::empty();
    for c in certs(&get("--roots", "")) {
        roots.add(c).unwrap();
    }
    let builder = ClientConfig::builder_with_protocol_versions(&versions).with_root_certificates(roots);
    let mut cfg = if get("--cert", "").is_empty() {
        builder.with_no_client_auth()
    } else {
        builder.with_client_auth_cert(certs(&get("--cert", "")), key(&get("--key", ""))).unwrap()
    };
    let alpn = get("--alpn", "");
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.split(',').map(|s| s.as_bytes().to_vec()).collect();
    }
    let cfg = Arc::new(cfg);
    let n: usize = get("--bytes", "11").parse().unwrap();
    let addr = get("--addr", "");
    let sni = get("--sni", "localhost");
    let resume = args.iter().any(|a| a == "--resume");
    let mut rc = once(&addr, cfg.clone(), &sni, n, "first", false);
    if rc == 0 && resume {
        rc = once(&addr, cfg.clone(), &sni, n, "second", true);
    }
    std::process::exit(rc);
}