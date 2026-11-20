//! Optional reply on the request stream. Kotlin verifies the offer signature and
//! commits the message before returning a signed application response.
use super::{arti_connect_to_onion, DEVICE_FRAME_MAX, DEVICE_QUEUE_BYTES_MAX, DEVICE_QUEUE_MAX};
use crate::network::contact_list_sync::MESSAGING_PORT;
use crate::util::lock_recover;
use arti_client::DataStream;
#[path = "device_chat_records.rs"]
mod records;
use once_cell::sync::Lazy;
use records::{read_offer, read_record, write_offer, write_record, MAX_REPLY};
use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

type ChatError = Box<dyn Error + Send + Sync>;
const STREAM_LIFETIME: Duration = Duration::from_secs(12);
static NEXT: AtomicU64 = AtomicU64::new(1);
static INBOX: Lazy<Mutex<VecDeque<Vec<u8>>>> = Lazy::new(|| Mutex::new(VecDeque::new()));
static STREAMS: Lazy<Mutex<HashMap<u64, (Instant, DataStream)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

fn expects_reply(wire: &[u8]) -> bool {
    wire.len() >= 275 && wire[0] == 0xc0 && wire[5] == 2 && matches!(wire[6], 1 | 3)
}

pub async fn receive(
    mut stream: DataStream,
    frame: Vec<u8>,
    cancel: CancellationToken,
) -> Result<(), ChatError> {
    let offer = if expects_reply(&frame) {
        if let Ok(_permit) = READERS.try_acquire() {
            timeout(Duration::from_secs(1), read_offer(&mut stream))
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        }
    } else {
        None
    };
    let mut queue = lock_recover(&INBOX);
    if cancel.is_cancelled()
        || queue.len() >= DEVICE_QUEUE_MAX
        || queue.iter().map(Vec::len).sum::<usize>() + frame.len() + 72 > DEVICE_QUEUE_BYTES_MAX
    {
        return Err("Chat inbox unavailable".into());
    }
    let mut handle = 0;
    if offer.is_some() {
        let mut streams = lock_recover(&STREAMS);
        streams.retain(|_, (at, _)| at.elapsed() < STREAM_LIFETIME);
        if streams.len() < 32 {
            handle = NEXT.fetch_add(1, Ordering::Relaxed);
            streams.insert(handle, (Instant::now(), stream));
        }
    }
    let mut packet = Vec::with_capacity(8 + 64 + frame.len());
    packet.extend_from_slice(&handle.to_be_bytes());
    if handle != 0 {
        packet.extend_from_slice(&offer.unwrap());
    }
    packet.extend_from_slice(&frame);
    queue.push_back(packet);
    Ok(())
}

pub fn poll() -> Option<Vec<u8>> {
    let packet = lock_recover(&INBOX).pop_front();
    lock_recover(&STREAMS).retain(|_, (at, _)| at.elapsed() < STREAM_LIFETIME);
    packet
}

pub fn clear() {
    lock_recover(&INBOX).clear();
    lock_recover(&STREAMS).clear();
}

pub async fn reply(handle: u64, wire: &[u8]) -> bool {
    let entry = lock_recover(&STREAMS).remove(&handle);
    let Some((at, mut stream)) = entry else {
        return false;
    };
    if at.elapsed() >= STREAM_LIFETIME
        || !(275..=MAX_REPLY).contains(&wire.len())
        || wire[0] != 0xc0
        || !matches!(wire[6], 2 | 4 | 7 | 8)
    {
        return false;
    }
    timeout(Duration::from_secs(2), write_record(&mut stream, wire))
        .await
        .is_ok_and(|r| r.is_ok())
}

pub async fn send(onion: &str, wire: &[u8], signature: &[u8]) -> Result<Vec<u8>, ChatError> {
    if !expects_reply(wire) || wire.len() > DEVICE_FRAME_MAX || signature.len() != 64 {
        return Err("Invalid chat request".into());
    }
    let mut stream = timeout(Duration::from_secs(35), async {
        let mut stream = arti_connect_to_onion(onion, MESSAGING_PORT).await?;
        stream.write_message(wire).await?;
        Ok::<_, ChatError>(stream)
    })
    .await??;
    // An older peer can close after the first record and send a reverse ACK.
    Ok(timeout(Duration::from_secs(8), async {
        write_offer(&mut stream.stream, signature).await?;
        read_record(&mut stream.stream, MAX_REPLY).await
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default())
}
