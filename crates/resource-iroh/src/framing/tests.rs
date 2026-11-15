use std::cell::Cell;
use std::task::Waker;

use super::*;

#[test]
fn every_header_and_payload_cut_resumes_without_duplication_or_stale_output() {
    for payload in [vec![], vec![0x71; 11]] {
        let mut expected = (payload.len() as u64).to_be_bytes().to_vec();
        expected.extend(&payload);
        for cut in 0..=expected.len() {
            let mut frame = FrameWrite::new(payload.clone());
            let mut output = Vec::new();
            let mut cx = Context::from_waker(Waker::noop());
            let mut checks = 0;
            let result = frame.poll_write(
                &mut cx,
                || {
                    checks += 1;
                    Ok(())
                },
                |_, bytes| {
                    let count = bytes.len().min(cut - output.len());
                    if count == 0 {
                        return Poll::Pending;
                    }
                    output.extend_from_slice(&bytes[..count]);
                    Poll::Ready(Ok(count))
                },
            );
            assert_eq!(output, expected[..cut]);
            assert!(checks >= 1);
            assert_eq!(result.is_ready(), cut == expected.len());
            let result = frame.poll_write(
                &mut cx,
                || Ok(()),
                |_, bytes| {
                    // Exercise every remaining cursor one byte at a time.
                    output.push(bytes[0]);
                    Poll::Ready(Ok(1))
                },
            );
            assert!(matches!(result, Poll::Ready(Ok(()))));
            assert_eq!(output, expected);
            // Even the already completed frame must recheck its source.
            assert!(matches!(
                frame.poll_write(
                    &mut cx,
                    || Err(TransportError::Finished),
                    |_, _| panic!("stale frame wrote bytes")
                ),
                Poll::Ready(Err(TransportError::Finished))
            ));
        }
        // Invalidate inside the write callback, at every boundary including
        // the final byte. The next write OR successful completion must fail.
        for cut in 1..=expected.len() {
            let mut frame = FrameWrite::new(payload.clone());
            let mut output = Vec::new();
            let live = Cell::new(true);
            let result = frame.poll_write(
                &mut Context::from_waker(Waker::noop()),
                || {
                    if live.get() {
                        Ok(())
                    } else {
                        Err(TransportError::Finished)
                    }
                },
                |_, bytes| {
                    assert!(live.get(), "qualification was not checked between writes");
                    let count = bytes.len().min(cut - output.len());
                    output.extend_from_slice(&bytes[..count]);
                    if output.len() == cut {
                        live.set(false);
                    }
                    Poll::Ready(Ok(count))
                },
            );
            assert!(matches!(result, Poll::Ready(Err(TransportError::Finished))));
            assert_eq!(output, expected[..cut]);
        }
    }
}

#[test]
fn pending_zero_and_failed_writes_never_consume_the_frame_cursor() {
    let mut frame = FrameWrite::new(vec![0x71; 3]);
    let expected = frame.remaining().to_vec();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        frame
            .poll_write(&mut cx, || Ok(()), |_, _| Poll::Pending)
            .is_pending()
    );
    assert!(matches!(
        frame.poll_write(&mut cx, || Ok(()), |_, _| Poll::Ready(Ok(0))),
        Poll::Ready(Err(TransportError::WriteZero))
    ));
    assert!(matches!(
        frame.poll_write(
            &mut cx,
            || Ok(()),
            |_, _| Poll::Ready(Err(TransportError::UnexpectedEnd))
        ),
        Poll::Ready(Err(TransportError::UnexpectedEnd))
    ));
    assert_eq!(frame.remaining(), expected);
}
