# Third-party notices

The reach library is MIT OR Apache-2.0 (see `LICENSE-MIT` and `LICENSE-APACHE`). One file derives from other
people's work, and its notice is carried here.

## str0m-rust-crypto

- Crate: `str0m-rust-crypto` 0.7.0, <https://crates.io/crates/str0m-rust-crypto>
- Source: <https://github.com/algesten/str0m> (the `crypto/rust-crypto` folder), licensed MIT OR Apache-2.0 in the
  crate's manifest
- Derived file: `webrtc/src/crypto.rs`: its `Dtls` provider and `Instance` wrapper are adapted from the crate's
  `src/dtls.rs`. The adaptation drops certificate generation, keeps the DTLS server cookie on, builds
  the settings once and shares them, and hides the session state from the debug output. The rest of that file (the STUN HMAC, SHA-1 and SHA-256 digests on `ring`,
  and the refusing SRTP provider) is written for this library.

The crate's published package carries no license file. The upstream repository's license file (`LICENSE-MIT.txt`)
reads, in full:

    Copyright 2022 Martin Algesten

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
