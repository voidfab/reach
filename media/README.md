# reach_media


Media riders for reach: audio and video carried as a session's datagrams.

- `rider`: the closed table of media riders (`rtp-audio`, `video-frames`) and the format words each offers.
- `rtp` and `audio`: the RTP fixed header and an AES67-style L24/L16 packetizer and depacketizer (sequence wrap,
  timestamp continuity, loss, reordering, duplicates, RFC 3550 jitter, a receiver report).
- `video`: whole video frames cut into datagrams and reassembled under caps.
- `clock`: PTP-to-RTP clock arithmetic and the SDP media lines.
- `link`: `MediaLink`, which holds every datagram to the streams a session declared and drops the rest before a
  decoder reads them.
- `omt`: Open Media Transport (OMT 1.0) frames, read and written without I/O.

## What it does not do

No vendor SDK (a proprietary bridge belongs at the edge, in its own crate), no socket and no async runtime. Nothing
serves it yet: there is no protocol name or grant word for a media rider until its design is accepted.

## Test

```sh
cargo test --locked -p reach_media
```

The loopback tests pace 48 kHz audio in real time over the kit's in-memory carrier and print one `MEDIA-RECEIPT`
JSON line each with what they measured.
