//! Looks for the voice key in freed heap memory on the read path of a `Connection` (WP-L07, plan L4-4).
//!
//! This integration test is its own binary, so its scanning `#[global_allocator]` affects nothing else, and it sees
//! only the public API. The allocator hands out **zeroed** blocks (so a block never holds what an earlier owner left
//! in it) and, while armed, scans every block that is freed, including the old block of a `realloc`, for the byte
//! strings the test uses as key and nonces. A positive control in the same test frees a plain `Vec` holding a marker
//! and requires the scanner to find it, so a broken scanner fails the test instead of passing it.
//!
//! The server side is a reader that serves its bytes one to three at a time, so every frame arrives split, including
//! the `CryptSetup` frames: that is the case in which a growing read buffer could leave a partial key behind.
//!
//! What the scan cannot see: memory that is never freed before the process ends, copies that live on the stack or in
//! registers, libopus's C heap, and rustls (this test runs over an in-memory stream, below TLS).

use std::alloc::{GlobalAlloc, Layout, System};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use mumble_client::codec::{self, Encoder};
use mumble_client::connection::{Connection, ConnectionOptions, Event};
use mumble_client::handshake::{ClientInfo, Credentials};
use mumble_client::message::{write_message, Message, SecretCryptSetup};
use mumble_client::mumble_proto::tcp as proto;
use mumble_client::tcp::MessageType;
use mumble_client::voice::VoiceSession;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------------------------
// The scanning allocator
// ---------------------------------------------------------------------------------------------

/// The byte strings that must never be found in a freed block: three key families, 16 bytes each. They share a
/// prefix, which the scan looks for first.
const MARKERS: [[u8; 16]; 7] = [
    *b"\xE7\xA1MARK-key1-0001",
    *b"\xE7\xA1MARK-cnc1-0001",
    *b"\xE7\xA1MARK-snc1-0001",
    *b"\xE7\xA1MARK-key2-0002",
    *b"\xE7\xA1MARK-cnc2-0002",
    *b"\xE7\xA1MARK-snc2-0002",
    *b"\xE7\xA1MARK-snc3-0003",
];
const PREFIX: [u8; 6] = *b"\xE7\xA1MARK";

static ARMED: AtomicBool = AtomicBool::new(false);
static FOUND: [AtomicUsize; MARKERS.len()] = [const { AtomicUsize::new(0) }; MARKERS.len()];

/// Counts the markers inside `block`. Allocates nothing.
fn scan(block: &[u8]) {
    let mut start = 0;
    while start + MARKERS[0].len() <= block.len() {
        if block[start..start + PREFIX.len()] == PREFIX {
            for (index, marker) in MARKERS.iter().enumerate() {
                if block[start..start + marker.len()] == *marker {
                    FOUND[index].fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        start += 1;
    }
}

struct Scanning;

// SAFETY: every method delegates to `System`. The scan reads `layout.size()` bytes of a block that is still
// allocated and was handed out zeroed and initialised by `alloc_zeroed`, so each byte is initialised; the
// `GlobalAlloc` contract keeps the block valid until `dealloc` (or `realloc`) returns, and the scan happens before
// that call. The scan neither allocates nor frees.
unsafe impl GlobalAlloc for Scanning {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that a block never carries the content of an earlier owner into the scan.
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            // SAFETY: see the impl comment: the block is live and fully initialised until `System.dealloc`.
            scan(unsafe { std::slice::from_raw_parts(ptr, layout.size()) });
        }
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Allocate, copy, scan the old block, free it: a block freed by a reallocation is scanned too.
        // SAFETY: the caller guarantees `new_size` is valid for `layout.align()`.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: `new_layout` has a non-zero size (the `GlobalAlloc` contract of `realloc`).
        let new_ptr = unsafe { System.alloc_zeroed(new_layout) };
        if !new_ptr.is_null() {
            // SAFETY: both blocks are live, at least `min` bytes long, and do not overlap.
            unsafe { std::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size)) };
            if ARMED.load(Ordering::SeqCst) {
                // SAFETY: the old block is live and initialised until the `dealloc` below.
                scan(unsafe { std::slice::from_raw_parts(ptr, layout.size()) });
            }
            // SAFETY: `ptr` was allocated by this allocator with `layout`.
            unsafe { System.dealloc(ptr, layout) };
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: Scanning = Scanning;

fn found_total() -> usize {
    FOUND.iter().map(|count| count.load(Ordering::SeqCst)).sum()
}

fn reset_found() {
    for count in &FOUND {
        count.store(0, Ordering::SeqCst);
    }
}

fn found_report() -> String {
    FOUND
        .iter()
        .enumerate()
        .filter(|(_, count)| count.load(Ordering::SeqCst) > 0)
        .map(|(index, count)| format!("marker {index} found {} time(s)", count.load(Ordering::SeqCst)))
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------------------------
// The stream: the server's bytes in small pieces, the client's bytes into a sink
// ---------------------------------------------------------------------------------------------

/// Serves `data` one to three bytes per read (a fixed cycle), then the end of the stream; writes are discarded.
/// The data sits in a buffer that wipes itself on drop. At the stream offsets named in `bursts` a read delivers the
/// given number of bytes at once (as far as the reader's buffer has room), which is how a header and part of a key
/// arrive together.
struct Trickle {
    data: Zeroizing<Vec<u8>>,
    bursts: Vec<(usize, usize)>,
    position: usize,
    reads: usize,
}

impl AsyncRead for Trickle {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let size = self
            .bursts
            .iter()
            .find(|(offset, _)| *offset == self.position)
            .map_or(1 + self.reads % 3, |(_, size)| *size);
        let end = (self.position + size).min(self.data.len());
        let piece = &self.data[self.position..end];
        let n = piece.len().min(buf.remaining());
        buf.put_slice(&piece[..n]);
        self.position += n;
        self.reads += 1;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Trickle {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn crypt_setup(
    key: Option<&[u8; 16]>,
    client_nonce: Option<&[u8; 16]>,
    server_nonce: Option<&[u8; 16]>,
) -> proto::CryptSetup {
    proto::CryptSetup {
        key: key.map(|bytes| bytes.to_vec()),
        client_nonce: client_nonce.map(|bytes| bytes.to_vec()),
        server_nonce: server_nonce.map(|bytes| bytes.to_vec()),
    }
}

/// Appends one frame whose `CryptSetup` payload is followed by `padding` bytes of an unknown field, which a decoder
/// skips: the frame is larger than the reader's first buffer, so the buffer has to grow while the key is in it.
async fn push_padded_crypt_setup(bytes: &mut Vec<u8>, message: &proto::CryptSetup, padding: usize) {
    let mut payload = prost::Message::encode_to_vec(message);
    // Field 99, wire type 2 (length-delimited): tag 794, then the length, then the padding.
    payload.extend_from_slice(&[0x9A, 0x06]);
    prost::encoding::encode_varint(padding as u64, &mut payload);
    payload.resize(payload.len() + padding, 0);
    mumble_client::tcp::write_frame(bytes, MessageType::CryptSetup.into(), &payload).await.unwrap();
}

/// The server's bytes, and the offsets at which a read delivers several bytes at once:
///
/// - a `CryptSetup` of 16 KiB (more than the first read buffer holds) whose header and key arrive in one read, so
///   the buffer must grow while the key is in it;
/// - a second `CryptSetup` before `ServerSync`;
/// - after `ServerSync`, a `ChannelState` of 40 KB (it leaves the buffer with room to spare), one above the
///   copy-out threshold of the frame reader, and a resync `CryptSetup` whose start arrives in the same read as the
///   end of that large frame.
async fn server_bytes() -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut bytes = Vec::new();
    let mut bursts = Vec::new();
    bursts.push((bytes.len(), 24));
    push_padded_crypt_setup(
        &mut bytes,
        &crypt_setup(Some(&MARKERS[0]), Some(&MARKERS[1]), Some(&MARKERS[2])),
        16 * 1024,
    )
    .await;
    write_message(
        &mut bytes,
        MessageType::CryptSetup,
        &crypt_setup(Some(&MARKERS[3]), Some(&MARKERS[4]), Some(&MARKERS[5])),
    )
    .await
    .unwrap();
    write_message(&mut bytes, MessageType::ServerSync, &proto::ServerSync { session: Some(1), ..Default::default() })
        .await
        .unwrap();
    write_message(
        &mut bytes,
        MessageType::ChannelState,
        &proto::ChannelState { channel_id: Some(6), name: Some("b".repeat(40_000)), ..Default::default() },
    )
    .await
    .unwrap();
    write_message(
        &mut bytes,
        MessageType::ChannelState,
        &proto::ChannelState { channel_id: Some(7), name: Some("c".repeat(70_000)), ..Default::default() },
    )
    .await
    .unwrap();
    // The last bytes of the large frame and the start of the next one (header, tag, length, the whole nonce).
    bursts.push((bytes.len() - 3, 3 + 6 + 2 + 16 + 4));
    write_message(&mut bytes, MessageType::CryptSetup, &crypt_setup(None, None, Some(&MARKERS[6]))).await.unwrap();
    (bytes, bursts)
}

#[tokio::test]
async fn no_key_bytes_are_left_in_freed_memory_on_the_read_path() {
    let (server, bursts) = server_bytes().await;
    let server = Zeroizing::new(server);
    let info = ClientInfo { release: "librumble-test".into(), ..Default::default() };
    let credentials = Credentials::new("alice");
    let stream = Trickle { data: server, bursts, position: 0, reads: 0 };
    // Opus allocates in C where the scan cannot see; build it before the window opens.
    let encoder = Encoder::new(codec::Channels::Mono, codec::SAMPLE_RATE, codec::Preset::Voip).unwrap();
    reset_found();

    ARMED.store(true, Ordering::SeqCst);

    // Positive control: a plain buffer holding a marker, freed while armed, must be found.
    drop(std::hint::black_box(MARKERS[0].to_vec()));
    assert!(found_total() > 0, "the scanner did not find a marker in a freed plain Vec: it is broken");
    reset_found();

    let (mut connection, outcome) =
        Connection::from_stream_with_options(stream, &info, &credentials, ConnectionOptions::default()).await.unwrap();
    // The second CryptSetup replaced the first.
    let initial = outcome.crypt_setup.as_ref().expect("the handshake produced a CryptSetup");
    assert_eq!(initial.key(), Some(MARKERS[3].as_slice()));

    let mut session = VoiceSession::new(initial, None, encoder).unwrap();

    let mut channel_states_seen = 0;
    let resync = loop {
        let Event::Message(message) = connection.next_event().await.unwrap() else { panic!("the stream ended early") };
        match *message {
            Message::ChannelState(_) => channel_states_seen += 1,
            Message::CryptSetup(resync) => break resync,
            other => panic!("unexpected message {other:?}"),
        }
    };
    assert_eq!(channel_states_seen, 2);
    assert_eq!(resync.server_nonce(), Some(MARKERS[6].as_slice()));
    session.apply_crypt_setup_update(&resync).unwrap();
    let copy: SecretCryptSetup = resync.clone();
    assert_eq!(copy, resync);

    drop(copy);
    drop(resync);
    drop(session);
    drop(outcome);
    drop(connection);
    drop(credentials);
    drop(info);

    ARMED.store(false, Ordering::SeqCst);
    assert_eq!(found_total(), 0, "key material reached freed memory: {}", found_report());
}
