//! The proof that every tool call carries: the requester key's name, a
//! nonce, a timestamp and an HMAC of the call under the key, which never
//! travels. Every answer to a proved call carries the MAC of the answer.

use countersign_contract::NewRequest;
use countersign_core::ReleaseKey;
use countersign_core::ids::base64url;
use countersign_core::memory::DummyCredential;
use countersign_core::testing::later;
use http::Method;

use jiff::{SignedDuration, Timestamp};

use super::harness::{MAC_KEY, OTHER_KEY, Proof, Server, now};

fn seconds_from_now(seconds: i64) -> Timestamp {
    now()
        .checked_add(SignedDuration::from_secs(seconds))
        .unwrap()
}

fn new_request() -> String {
    serde_json::to_string(&NewRequest {
        credential: DummyCredential::NAME.to_owned(),
        purpose: "Run the dummy test".to_owned(),
        session: "s1".to_owned(),
        duration_seconds: 600,
        public_key: base64url(&ReleaseKey::generate().public_key().0),
    })
    .unwrap()
}

#[tokio::test]
async fn a_request_with_an_altered_body_is_refused() {
    let server = Server::new();
    let body = new_request();
    let proof = Proof::of(&Method::POST, "/api/requests", MAC_KEY, &body, now());
    let altered = body.replace("Run the dummy test", "Run the dummy tests");
    let answer = server
        .proved(
            Method::POST,
            "/api/requests",
            MAC_KEY,
            &proof,
            &altered,
            now(),
        )
        .await;
    assert_eq!(answer.status, 401, "{}", answer.body);
    assert_eq!(answer.code(), "countersign::requesters::refused");
    let answer = server
        .proved(Method::POST, "/api/requests", MAC_KEY, &proof, &body, now())
        .await;
    assert_eq!(answer.status, 201, "the unaltered call is accepted");
    assert!(answer.signed, "the answer carries its MAC");
}

#[tokio::test]
async fn a_replayed_call_is_refused() {
    let server = Server::new();
    let body = new_request();
    let proof = Proof::of(&Method::POST, "/api/requests", MAC_KEY, &body, now());
    let first = server
        .proved(Method::POST, "/api/requests", MAC_KEY, &proof, &body, now())
        .await;
    assert_eq!(first.status, 201, "{}", first.body);
    let replayed = server
        .proved(Method::POST, "/api/requests", MAC_KEY, &proof, &body, now())
        .await;
    assert_eq!(replayed.status, 401, "{}", replayed.body);
    assert_eq!(replayed.code(), "countersign::requesters::refused");
    assert!(replayed.signed, "the refusal of a replay carries its MAC");
}

#[tokio::test]
async fn a_call_replayed_at_the_edge_of_the_window_is_refused() {
    let server = Server::new();
    let body = new_request();
    let ahead = seconds_from_now(60);
    let proof = Proof::of(&Method::POST, "/api/requests", MAC_KEY, &body, ahead);
    let first = server
        .proved(Method::POST, "/api/requests", MAC_KEY, &proof, &body, now())
        .await;
    assert_eq!(first.status, 201, "{}", first.body);
    for after in [120, 121] {
        let replayed = server
            .proved(
                Method::POST,
                "/api/requests",
                MAC_KEY,
                &proof,
                &body,
                seconds_from_now(after),
            )
            .await;
        assert_eq!(
            replayed.status, 401,
            "a replay {after} seconds later, while its timestamp is still within 60 seconds: {}",
            replayed.body
        );
    }
}

#[tokio::test]
async fn a_call_60_seconds_from_the_servers_clock_is_accepted_and_61_is_refused() {
    let server = Server::new();
    let path = "/api/requests/AAAAAAAAAAAAAAAAAAAAAA";
    for (offset, status) in [(-61, 401), (-60, 404), (60, 404), (61, 401)] {
        let proof = Proof::of(&Method::GET, path, MAC_KEY, "", seconds_from_now(offset));
        let answer = server
            .proved(Method::GET, path, MAC_KEY, &proof, "", now())
            .await;
        assert_eq!(
            answer.status, status,
            "a call {offset} seconds from the server's clock"
        );
    }
}

#[tokio::test]
async fn a_call_with_a_bad_mac_stores_no_nonce() {
    let server = Server::new();
    let body = new_request();
    let proof = Proof::of(&Method::POST, "/api/requests", MAC_KEY, &body, now());
    let mut forged = proof.clone();
    forged.mac = base64url(&[0; 32]);
    let refused = server
        .proved(
            Method::POST,
            "/api/requests",
            MAC_KEY,
            &forged,
            &body,
            now(),
        )
        .await;
    assert_eq!(refused.status, 401);
    let accepted = server
        .proved(Method::POST, "/api/requests", MAC_KEY, &proof, &body, now())
        .await;
    assert_eq!(
        accepted.status, 201,
        "the forged call did not use up the nonce: {}",
        accepted.body
    );
}

#[tokio::test]
async fn a_call_more_than_60_seconds_from_the_servers_clock_is_refused() {
    let server = Server::new();
    let body = new_request();
    for at in [later(now(), -2), later(now(), 2)] {
        let proof = Proof::of(&Method::POST, "/api/requests", MAC_KEY, &body, at);
        let answer = server
            .proved(Method::POST, "/api/requests", MAC_KEY, &proof, &body, now())
            .await;
        assert_eq!(answer.status, 401, "a call made at {at}");
    }
}

#[tokio::test]
async fn the_4097th_nonce_within_two_minutes_is_refused() {
    let server = Server::new();
    let path = "/api/requests/AAAAAAAAAAAAAAAAAAAAAA";
    for index in 0..4096 {
        let answer = server.tool(Method::GET, path, MAC_KEY, "", now()).await;
        assert_eq!(
            answer.code(),
            "countersign::requests::not_found",
            "call {index} is answered"
        );
    }
    let answer = server.tool(Method::GET, path, MAC_KEY, "", now()).await;
    assert_eq!(answer.status, 429);
    assert_eq!(answer.code(), "countersign::requests::too_many_calls");
    assert!(answer.signed, "the refusal carries its MAC");
    let answer = server
        .tool(Method::GET, path, MAC_KEY, "", later(now(), 3))
        .await;
    assert_eq!(
        answer.code(),
        "countersign::requests::not_found",
        "nonces older than two minutes are forgotten"
    );
}

#[tokio::test]
async fn every_answer_to_a_proved_call_carries_its_mac() {
    let server = Server::new();
    let (status, _) = server.ask("s1", now()).await;
    let answers = [
        server
            .tool(
                Method::GET,
                &format!("/api/requests/{}", status.id),
                MAC_KEY,
                "",
                now(),
            )
            .await,
        server
            .tool(
                Method::GET,
                &format!("/api/requests/{}/release", status.id),
                MAC_KEY,
                "",
                now(),
            )
            .await,
        server
            .tool(Method::POST, "/api/requests", MAC_KEY, "not json", now())
            .await,
        server
            .tool(Method::GET, "/api/nothing", MAC_KEY, "", now())
            .await,
    ];
    for answer in answers {
        assert!(answer.signed, "{} {}", answer.status, answer.body);
    }
}

#[tokio::test]
async fn a_requester_that_fills_its_nonce_share_does_not_refuse_another() {
    let server = Server::new();
    let path = "/api/requests/AAAAAAAAAAAAAAAAAAAAAA";
    for _ in 0..4096 {
        server.tool(Method::GET, path, MAC_KEY, "", now()).await;
    }
    let full = server.tool(Method::GET, path, MAC_KEY, "", now()).await;
    assert_eq!(full.code(), "countersign::requests::too_many_calls");
    let other = server.tool(Method::GET, path, OTHER_KEY, "", now()).await;
    assert_eq!(
        other.code(),
        "countersign::requests::not_found",
        "another requester's call is still answered"
    );
}
