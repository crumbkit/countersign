//! The two loopback listeners: both bound, either taken stops the start,
//! and shutdown ends `serve`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use countersign_server::Listeners;

use super::harness::Server;

#[expect(
    clippy::disallowed_methods,
    reason = "the test holds a port, as another program would"
)]
fn hold(address: SocketAddr) -> std::net::TcpListener {
    std::net::TcpListener::bind(address).unwrap()
}

#[test]
fn it_listens_on_both_loopback_addresses_on_one_port() {
    let listeners = Listeners::bind(0).unwrap();
    let port = listeners.port();
    let addresses = listeners.addresses();
    assert_eq!(
        addresses,
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ]
    );
}

#[test]
fn it_refuses_to_start_when_127_0_0_1_is_taken() {
    let held = hold(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let port = held.local_addr().unwrap().port();
    let error = Listeners::bind(port).unwrap_err();
    assert_eq!(
        error.address,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    );
    assert!(error.to_string().contains(&format!("127.0.0.1:{port}")));
}

#[test]
fn it_refuses_to_start_when_the_ipv6_loopback_is_taken() {
    let held = hold(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0));
    let port = held.local_addr().unwrap().port();
    let error = Listeners::bind(port).unwrap_err();
    assert_eq!(
        error.address,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    );
    assert!(error.to_string().contains(&format!("[::1]:{port}")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test owns the serving task and joins it"
)]
async fn serve_answers_on_both_addresses_and_returns_at_shutdown() {
    let listeners = Listeners::bind(0).unwrap();
    let addresses = listeners.addresses();
    let port = listeners.port();
    let server = Server::on_port(port);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(listeners.serve(server.app.clone(), async {
        let _ = stopped.await;
    }));
    for address in addresses {
        let answer = get(address, port).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{address}: {answer}");
    }
    stop.send(()).unwrap();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(10), serving).await;
    assert!(
        matches!(ended, Ok(Ok(Ok(())))),
        "serve returns after shutdown"
    );
}

/// Sends `GET /enrol` to `address` with the `Host` of `port`.
async fn get(address: SocketAddr, port: u16) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    #[expect(clippy::disallowed_methods, reason = "the test is the client")]
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request =
        format!("GET /enrol HTTP/1.1\r\nhost: localhost:{port}\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}
