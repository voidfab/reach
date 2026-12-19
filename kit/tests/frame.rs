//! The seam's framers (`reach_core::frame`) over the in-memory carrier: `len32` frames and lines, read through one
//! buffered reader, with the limits and the cut-stream cases the reach protocols rely on.

use reach_core::alpn::MCP_ALPN;
use reach_core::frame::{write_len32, write_line, FrameError, FrameReader};
use reach_core::session::{SendPipe, Session};
use reach_core::PeerId;
use reach_kit::mem::{block_on, pair};

/// A one-way stream between two ends: the writer, and a buffered reader on the other end.
fn stream() -> (Box<dyn SendPipe>, FrameReader) {
    let (dialer, listener) = pair(
        PeerId::from_bytes([1; 32]),
        PeerId::from_bytes([9; 32]),
        MCP_ALPN,
        None,
    );
    block_on(async {
        let send = dialer.open_uni().await.expect("open");
        let recv = listener.accept_uni().await.expect("accept");
        (send, FrameReader::new(recv))
    })
}

#[test]
fn len32_frames_and_lines_share_one_reader() {
    let (mut send, mut reader) = stream();
    block_on(async {
        write_len32(send.as_mut(), b"hello", 64).await.unwrap();
        write_len32(send.as_mut(), b"", 64).await.unwrap();
        write_line(send.as_mut(), b"{\"a\":1}").await.unwrap();
        write_line(send.as_mut(), b"").await.unwrap();
        write_line(send.as_mut(), b"cr kept\r").await.unwrap();
        send.finish().unwrap();
        assert_eq!(reader.read_len32(64).await.unwrap().unwrap(), b"hello");
        assert_eq!(reader.read_len32(64).await.unwrap().unwrap(), b"");
        assert_eq!(reader.read_line(64).await.unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(reader.read_line(64).await.unwrap().unwrap(), b"");
        assert_eq!(reader.read_line(64).await.unwrap().unwrap(), b"cr kept\r");
        assert_eq!(reader.read_line(64).await.unwrap(), None, "a clean end");
        assert_eq!(reader.read_len32(64).await.unwrap(), None, "a clean end");
    });
}

#[test]
fn a_frame_over_the_cap_is_refused_from_its_header() {
    let (mut send, mut reader) = stream();
    block_on(async {
        // Only the header is ever sent: the body is refused before it is read.
        send.write_all(&0xFFFF_FFF0u32.to_be_bytes()).await.unwrap();
        assert_eq!(
            reader.read_len32(1024).await,
            Err(FrameError::TooLarge(0xFFFF_FFF0))
        );
        assert_eq!(
            write_len32(send.as_mut(), &[0u8; 65], 64).await,
            Err(FrameError::TooLarge(65))
        );
    });
}

#[test]
fn a_line_still_open_past_the_cap_is_refused() {
    let (mut send, mut reader) = stream();
    block_on(async {
        send.write_all(&[b'x'; 2048]).await.unwrap();
        assert!(matches!(
            reader.read_line(1024).await,
            Err(FrameError::TooLarge(n)) if n > 1024
        ));
    });
    let (mut send, mut reader) = stream();
    block_on(async {
        let mut long = vec![b'y'; 100];
        long.push(b'\n');
        send.write_all(&long).await.unwrap();
        assert_eq!(reader.read_line(99).await, Err(FrameError::TooLarge(100)));
    });
    let (mut send, mut reader) = stream();
    block_on(async {
        let mut exact = vec![b'z'; 100];
        exact.push(b'\n');
        send.write_all(&exact).await.unwrap();
        assert_eq!(reader.read_line(100).await.unwrap().unwrap().len(), 100);
    });
}

#[test]
fn a_stream_that_ends_inside_a_frame_is_cut() {
    let (mut send, mut reader) = stream();
    block_on(async {
        send.write_all(&[0, 0]).await.unwrap();
        send.finish().unwrap();
        assert_eq!(reader.read_len32(64).await, Err(FrameError::Cut));
    });
    let (mut send, mut reader) = stream();
    block_on(async {
        send.write_all(&[0, 0, 0, 9, b'a', b'b']).await.unwrap();
        send.finish().unwrap();
        assert_eq!(reader.read_len32(64).await, Err(FrameError::Cut));
    });
    let (mut send, mut reader) = stream();
    block_on(async {
        send.write_all(b"no newline").await.unwrap();
        send.finish().unwrap();
        assert_eq!(reader.read_line(64).await, Err(FrameError::Cut));
    });
}

#[test]
fn a_frame_larger_than_one_read_arrives_whole() {
    let (mut send, mut reader) = stream();
    block_on(async {
        let big: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        write_len32(send.as_mut(), &big, 65_536).await.unwrap();
        write_line(send.as_mut(), b"after").await.unwrap();
        assert_eq!(reader.read_len32(65_536).await.unwrap().unwrap(), big);
        assert_eq!(reader.read_line(64).await.unwrap().unwrap(), b"after");
    });
}
