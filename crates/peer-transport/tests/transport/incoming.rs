use super::*;

#[tokio::test]
async fn unfinished_incoming_does_not_block_another_authenticated_connection() {
    deadline(async {
        let pair = Pair::new().await;
        for cancel_finish in [false, true] {
            let mut outgoing = std::pin::pin!(pair.endpoints[0].connect(pair.endpoints[1].addr()));
            let incoming = tokio::select! {
                result = &mut outgoing => panic!("TLS completed before incoming acceptance: {}", result.is_ok()),
                incoming = pair.endpoints[1].accept_incoming() => incoming.unwrap(),
            };
            // Keep the original handshake unaccepted while completing a second
            // connection through the same endpoint and device authentication.
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = pair.authenticate([a, b]).await;
            if cancel_finish {
                drop(incoming.finish());
            } else {
                drop(incoming);
            }
            assert!(outgoing.await.is_err());
            for (index, link) in [&a, &b].into_iter().enumerate() {
                assert_eq!(
                    pair.kernels[index].check_device_session(link.session(), link.observation()),
                    Ok(pair.actors[1 - index].subject),
                );
            }
            drop((a, b));
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
