use peer_transport::{DeviceSourceQueue, FileFetchAction, FileFetchDriver};

use super::*;

impl World {
    fn check_driver(&mut self, trace: &[crate::trace_replay::Step<8>]) {
        self.runtime.block_on(tokio::task::yield_now());
        let ids: [FileFetchId; 2] = std::array::from_fn(|task| {
            let mut bytes = [0xc3; 32];
            bytes[0] = u8::try_from(task).unwrap();
            bytes[1..9].copy_from_slice(&self.trace.to_le_bytes());
            FileFetchId::from_bytes(bytes)
        });
        self.trace = self.trace.checked_add(1).unwrap();
        let handle = local(&self.receiver, &self.pair.actors[1]);
        let key = index();
        let mut driver = FileFetchDriver::new(
            &self.receiver,
            &handle,
            &key,
            DeviceSourceQueue::new(),
            RESPONSE_BUDGET,
        )
        .unwrap();
        let mut objects = Objects::default();
        let mut present = false;
        let mut result = -1;
        let mut task = -1;
        for (position, step) in trace.iter().enumerate() {
            let [action, item, extra, other] = step.event;
            assert_eq!((extra, other), (0, 0));
            if position == 0 {
                assert_eq!(step.event, [0, 0, 0, 0]);
            } else {
                assert!((1..=8).contains(&action));
                assert!((0..if [1, 2, 6].contains(&action) { 2 } else { 1 }).contains(&item));
                let item = usize::try_from(item).unwrap();
                task = -1;
                result = match action {
                    1 => {
                        request(
                            &mut self.receiver,
                            &handle,
                            ids[item],
                            &scope(
                                FactId::from_object_id(ObjectId::from_bytes([0xb1; 32])),
                                ReplicaBodySelection::Full,
                            ),
                        );
                        1
                    }
                    2 => match self.receiver.cancel_file_fetch(
                        &handle,
                        ids[item],
                        &mut Entropy(0x7c),
                    ) {
                        Ok(_) => 1,
                        Err(IntentError::UnknownFileFetch) => 0,
                        Err(error) => panic!("unexpected cancellation: {error:?}"),
                    },
                    3 => {
                        let inserted = driver
                            .insert_source(self.receiver.kernel().unwrap(), self.source.clone())
                            .unwrap();
                        assert_eq!(inserted, !present);
                        present = true;
                        i64::from(inserted)
                    }
                    4 => {
                        let removed = driver.remove_source(&self.source);
                        assert_eq!(removed, present);
                        present = false;
                        i64::from(removed)
                    }
                    5 => {
                        let action = {
                            let mut next = pin!(driver.next());
                            next.as_mut().poll(&mut Context::from_waker(Waker::noop()))
                        };
                        match action {
                            Poll::Pending => 0,
                            Poll::Ready(FileFetchAction::Ready(ready)) => {
                                task = i64::try_from(
                                    ids.iter().position(|id| *id == ready.id).unwrap(),
                                )
                                .unwrap();
                                assert!(std::ptr::eq(ready.connection(), &*self.source));
                                // Preserve admission and cycle the actual local
                                // FIFO without opening any network stream.
                                driver.waits_mut().resume(ready.into_result().unwrap());
                                2
                            }
                            Poll::Ready(action) => {
                                let result = match action {
                                    FileFetchAction::Scan => 1,
                                    FileFetchAction::Changed => 3,
                                    FileFetchAction::Ready(_) => unreachable!(),
                                };
                                assert!(
                                    driver
                                        .advance(
                                            action,
                                            &mut self.receiver,
                                            &mut objects,
                                            &[],
                                            &mut NoEntropy,
                                        )
                                        .unwrap()
                                        .is_none()
                                );
                                result
                            }
                        }
                    }
                    6 => i64::try_from(driver.waits_mut().cancel(ids[item])).unwrap(),
                    7 => {
                        driver.rescan();
                        1
                    }
                    8 => {
                        assert!(
                            pin!(driver.next())
                                .as_mut()
                                .poll(&mut Context::from_waker(Waker::noop()),)
                                .is_pending()
                        );
                        0
                    }
                    _ => unreachable!(),
                };
            }
            let phases = ids.map(|id| match self.receiver.file_fetch_status(&handle, id) {
                Ok(status) => match status.phase {
                    FileFetchPhase::Pending => 1,
                    FileFetchPhase::Cancelled => 2,
                    FileFetchPhase::Acquired => panic!("scheduling acquired a private wish"),
                },
                Err(IntentError::UnknownFileFetch) => 0,
                Err(error) => panic!("unexpected wish status: {error:?}"),
            });
            assert_eq!(
                [
                    phases[0],
                    phases[1],
                    i64::from(present),
                    i64::try_from(driver.waits_mut().len()).unwrap(),
                    result,
                    task,
                    i64::try_from(self.receiver.pending_file_fetch_count(&handle).unwrap())
                        .unwrap(),
                    0
                ],
                step.observation,
                "fetch-driver mismatch at line {}",
                step.line,
            );
            assert_eq!(objects.reads.get(), 0);
            assert_eq!(objects.recoveries, 0);
            assert!(objects.bytes.is_empty());
        }
        drop(driver);
        for id in ids {
            match self
                .receiver
                .cancel_file_fetch(&handle, id, &mut Entropy(0x7e))
            {
                Ok(_) | Err(IntentError::UnknownFileFetch) => {}
                Err(error) => panic!("unexpected cleanup failure: {error:?}"),
            }
        }
        assert_eq!(self.receiver.pending_file_fetch_count(&handle).unwrap(), 0);
    }
}

#[test]
#[ignore = "requires TLC driver graph; run node verification/fetch-events/check.mjs through mise"]
fn replays_tlc_fetch_driver_graph() {
    let path = std::env::var_os("NOOSALT_FETCH_DRIVER_TRACES").expect("missing driver graph");
    let counts = crate::trace_replay::replay(path, World::new, World::check_driver);
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} fetch-driver transitions on {} workers",
        counts.traces, counts.transitions, counts.workers,
    );
}
