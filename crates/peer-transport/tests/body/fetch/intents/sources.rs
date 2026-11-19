use std::sync::Arc;

use peer_transport::{DeviceSourceQueue, FileFetchSchedule, TransportEndpoint};

use super::*;

#[path = "sources/conformance.rs"]
mod conformance;

#[tokio::test]
async fn another_admitted_device_takes_over_one_wish_without_reviving_the_abandoned_source() {
    deadline(async {
        let endpoints = [
            TransportEndpoint::bind(builder()).await.unwrap(),
            TransportEndpoint::bind(builder()).await.unwrap(),
            TransportEndpoint::bind(builder()).await.unwrap(),
        ];
        let actors = [
            Actor::new(10, endpoints[0].id()),
            Actor::new(30, endpoints[1].id()),
            Actor::new(50, endpoints[2].id()),
        ];
        let (mut original, _) = setup(TestRepository::default(), &actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &actors, 1, true);
        let (mut alternate, _) = setup(TestRepository::default(), &actors, 2, true);
        let mut original_objects = Objects::default();
        let mut alternate_objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[
            b"an authenticated committed prefix",
            b"the remaining suffix",
        ]);
        body.cache(&mut original, &mut original_objects);
        body.cache(&mut alternate, &mut alternate_objects);
        let fact = body.retain(&mut original, &actors[0], vec![]);
        for session in [&mut receiver, &mut alternate] {
            session
                .retain_history_candidate(fact.original(), &mut Entropy(0x75))
                .unwrap();
        }
        let original_id = fact.id();
        let handle = local(&receiver, &actors[1]);
        let selection = scope(original_id, ReplicaBodySelection::Full);
        request(&mut receiver, &handle, FETCH, &selection);
        let (out, incoming) = tokio::join!(
            endpoints[0].connect(endpoints[1].addr()),
            endpoints[1].accept(),
        );
        let (a, wa) = out.unwrap();
        let (b, wb) = incoming.unwrap().unwrap();
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate_peers(
            [a, b],
            [&actors[0], &actors[1]],
            [original.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let b = Arc::new(b);
        let mut idle = FileFetchSchedule::new(&handle, DeviceSourceQueue::new());
        assert!(idle.next(&mut receiver).unwrap().is_none());
        let mut sources = idle.into_sources();
        assert!(
            sources
                .insert(receiver.kernel().unwrap(), b.clone())
                .unwrap()
        );
        assert!(
            !sources
                .insert(receiver.kernel().unwrap(), b.clone())
                .unwrap()
        );
        let first_source = sources.next(receiver.kernel().unwrap()).unwrap().unwrap();
        assert!(Arc::ptr_eq(&first_source, &b));
        let key = index();
        let (mut server, client) = open(
            [&a, &first_source],
            &mut original,
            &mut original_objects,
            &receiver,
            &key,
            selection.clone(),
        )
        .await;
        let mut leader = client
            .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
            .unwrap();
        for object in &body.ordered[..2] {
            assert_eq!(
                leader
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::NeedsNetwork
            );
            let (next, reply) = tokio::join!(leader.exchange(), async {
                let mut reply = prepare(
                    server.receive().await.unwrap().unwrap(),
                    &original,
                    &original_objects,
                );
                poll_fn(|cx| reply.poll_send(&original, &original_objects, cx))
                    .await
                    .unwrap()
            });
            leader = next.unwrap();
            server = reply;
            assert_eq!(
                leader
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Staged(object.id())
            );
            assert_eq!(
                leader
                    .advance(&mut receiver, &mut received, &mut Entropy(0x76))
                    .unwrap(),
                BodyFetchProgress::Retained(object.id())
            );
        }
        assert_eq!(
            leader
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::NeedsNetwork
        );
        let mut stalled = Box::pin(leader.exchange());
        let unanswered = tokio::select! {
            request = server.receive() => request.unwrap().unwrap(),
            _ = &mut stalled => panic!("old source has not sent its suffix"),
        };
        let (out, incoming) = tokio::join!(
            endpoints[2].connect(endpoints[1].addr()),
            endpoints[1].accept(),
        );
        let (c, wc) = out.unwrap();
        let (d, wd) = incoming.unwrap().unwrap();
        let wc = tokio::spawn(wc);
        let wd = tokio::spawn(wd);
        let [c, d] = authenticate_peers(
            [c, d],
            [&actors[2], &actors[1]],
            [alternate.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let d = Arc::new(d);
        assert!(
            sources
                .insert(receiver.kernel().unwrap(), d.clone())
                .unwrap()
        );
        let other = FileFetchId::from_bytes([0x92; 32]);
        let arrival = FileFetchId::from_bytes([0x93; 32]);
        request(&mut receiver, &handle, other, &selection);
        let mut schedule = FileFetchSchedule::new(&handle, sources);
        let mut scan = schedule.scan();
        let mut second_source = None;
        // A late wish cannot extend the current source's finite sweep. All
        // original wishes visit both sources, even while the first awaits IO.
        for (position, (id, expected)) in [
            (FETCH, &b),
            (other, &b),
            (FETCH, &d),
            (arrival, &d),
            (other, &d),
        ]
        .into_iter()
        .enumerate()
        {
            let turn = scan.next(&mut receiver).unwrap().unwrap();
            assert_eq!(turn.id, id);
            assert!(Arc::ptr_eq(&turn.connection, expected));
            if position == 0 {
                request(&mut receiver, &handle, arrival, &selection);
            }
            if id == FETCH && Arc::ptr_eq(expected, &d) {
                second_source = Some(turn.connection);
            }
        }
        // Exhaustion is latched even though all three wishes remain pending.
        // It adds no durable result and lets the host await actual events.
        assert_eq!(receiver.pending_file_fetch_count(&handle).unwrap(), 3);
        for _ in 0..2 {
            assert!(scan.next(&mut receiver).unwrap().is_none());
        }
        drop(scan);
        let mut scan = schedule.scan();
        let turn = scan.next(&mut receiver).unwrap().unwrap();
        assert_eq!(turn.id, FETCH);
        assert!(Arc::ptr_eq(&turn.connection, &b));
        drop(scan);
        // Restarting midway includes the unfinished source exactly once,
        // preserving both the source cursor and original pending FIFO.
        let mut scan = schedule.scan();
        for (id, expected) in [
            (arrival, &b),
            (other, &b),
            (FETCH, &d),
            (arrival, &d),
            (other, &d),
        ] {
            let turn = scan.next(&mut receiver).unwrap().unwrap();
            assert_eq!(turn.id, id);
            assert!(Arc::ptr_eq(&turn.connection, expected));
        }
        assert!(scan.next(&mut receiver).unwrap().is_none());
        drop(scan);
        for id in [other, arrival] {
            receiver
                .cancel_file_fetch(&handle, id, &mut Entropy(0x7c))
                .unwrap();
        }
        let mut sources = schedule.into_sources();
        let second_source = second_source.unwrap();
        assert!(Arc::ptr_eq(&second_source, &d));
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .check_device_session(d.session(), d.observation()),
            Ok(actors[2].subject)
        );
        let (server, client) = open(
            [&c, &second_source],
            &mut alternate,
            &mut alternate_objects,
            &receiver,
            &key,
            selection,
        )
        .await;
        let mut waiter = client
            .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
            .unwrap();
        for object in &body.ordered[..2] {
            assert_eq!(
                waiter
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Retained(object.id())
            );
        }
        assert_eq!(
            waiter
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::WaitingForShared
        );
        let mut waiting = Box::pin(waiter.wait_for_shared());
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let before = (
            received.bytes.len(),
            received.reads.get(),
            received.recoveries,
        );
        drop(stalled);
        assert!(sources.remove(&b));
        assert!(
            wakes.count() > 0,
            "old source still owns shared responsibility"
        );
        assert_eq!(
            (
                received.bytes.len(),
                received.reads.get(),
                received.recoveries
            ),
            before
        );
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Pending
        );
        let mut waiter = waiting.await.unwrap();
        assert_eq!(
            waiter
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::NeedsNetwork
        );
        // Cancelling the old stream does not close either device session.
        for (link, expected) in [(&b, actors[0].subject), (&d, actors[2].subject)] {
            assert_eq!(
                receiver
                    .kernel()
                    .unwrap()
                    .check_device_session(link.session(), link.observation()),
                Ok(expected)
            );
        }
        let ((), (status, discarded, exchanges)) =
            tokio::join!(serve(server, &alternate, &alternate_objects), async {
                let mut discarded = Vec::new();
                let mut exchanges = 0;
                loop {
                    match waiter
                        .advance(&mut receiver, &mut received, &mut Entropy(0x77))
                        .unwrap()
                    {
                        BodyFetchProgress::NeedsNetwork => {
                            waiter = waiter.exchange().await.unwrap();
                            exchanges += 1;
                        }
                        BodyFetchProgress::Discarded(id) => discarded.push(id),
                        BodyFetchProgress::Retained(_) | BodyFetchProgress::Staged(_) => {}
                        BodyFetchProgress::Complete => break,
                        BodyFetchProgress::WaitingForShared => {
                            panic!("new source did not acquire the released responsibility")
                        }
                    }
                }
                (
                    finish(waiter, &mut receiver, &received, &handle),
                    discarded,
                    exchanges,
                )
            });
        assert!(discarded.is_empty());
        assert_eq!(
            exchanges, 1,
            "the new source must send only the missing suffix"
        );
        assert_eq!((status.id, status.phase), (FETCH, FileFetchPhase::Acquired));
        assert_eq!(receiver.file_fetches(&handle).unwrap().count(), 3);
        assert_eq!(received.bytes.len(), body.ordered.len());
        for object in &body.ordered {
            assert_eq!(received.bytes.get(&object.id()), Some(object));
        }
        assert_eq!(alternate_objects.reads.get(), body.ordered.len());
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
        let read = receiver
            .kernel()
            .unwrap()
            .open_read(
                &actors[1].caller(receiver.kernel().unwrap()),
                DOMAIN,
                RESOURCE,
                &[],
            )
            .unwrap();
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .read_fact(&read, original_id)
                .unwrap()
                .original(),
            fact.original()
        );
        // The peer may learn the reset or merely queue late bytes. Neither
        // outcome recreates the abandoned receiver or accepts its reply.
        let before = (
            received.bytes.len(),
            received.reads.get(),
            received.recoveries,
        );
        let mut late = prepare(unanswered, &original, &original_objects);
        drop(late.poll_send(
            &original,
            &original_objects,
            &mut Context::from_waker(Waker::noop()),
        ));
        drop(late);
        assert_eq!(
            (
                received.bytes.len(),
                received.reads.get(),
                received.recoveries
            ),
            before
        );
        assert_eq!(receiver.file_fetch_status(&handle, FETCH).unwrap(), &status);
        let mut idle = FileFetchSchedule::new(&handle, sources);
        assert!(idle.next(&mut receiver).unwrap().is_none());
        let mut sources = idle.into_sources();
        assert_eq!(
            receiver
                .plan_collection(&body.ids())
                .unwrap()
                .objects()
                .len(),
            body.ordered.len()
        );
        let (out, incoming) = tokio::join!(
            endpoints[0].connect(endpoints[1].addr()),
            endpoints[1].accept(),
        );
        let (e, we) = out.unwrap();
        let (f, wf) = incoming.unwrap().unwrap();
        let we = tokio::spawn(we);
        let wf = tokio::spawn(wf);
        let [e, f] = authenticate_peers(
            [e, f],
            [&actors[0], &actors[1]],
            [original.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let f = Arc::new(f);
        assert!(
            sources
                .insert(receiver.kernel().unwrap(), f.clone())
                .unwrap()
        );
        assert!(
            !sources.remove(&b),
            "late removal must preserve the replacement"
        );
        assert!(Arc::ptr_eq(
            &sources.next(receiver.kernel().unwrap()).unwrap().unwrap(),
            &d
        ));
        assert!(Arc::ptr_eq(
            &sources.next(receiver.kernel().unwrap()).unwrap().unwrap(),
            &f
        ));
        drop(d.observation().close_on_drop());
        drop(f.observation().close_on_drop());
        let mut schedule = FileFetchSchedule::new(&handle, sources);
        let cleanup = FileFetchId::from_bytes([0x94; 32]);
        request(
            &mut receiver,
            &handle,
            cleanup,
            &scope(original_id, ReplicaBodySelection::Full),
        );
        let mut scan = schedule.scan();
        assert!(scan.next(&mut receiver).is_err());
        assert!(scan.next(&mut receiver).is_err());
        assert!(scan.next(&mut receiver).unwrap().is_none());
        drop(scan);
        assert_eq!(
            receiver.file_fetch_status(&handle, cleanup).unwrap().phase,
            FileFetchPhase::Pending
        );
        let mut sources = schedule.into_sources();
        assert!(
            sources
                .insert(receiver.kernel().unwrap(), f.clone())
                .is_err()
        );
        drop((first_source, second_source, sources, e, f));
        drop((a, b, c, d));
        wa.await.unwrap();
        wb.await.unwrap();
        wc.await.unwrap();
        wd.await.unwrap();
        we.await.unwrap();
        wf.await.unwrap();
    })
    .await;
}
