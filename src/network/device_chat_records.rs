use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::io::{Error, ErrorKind, Result};

pub const MAX_REPLY: usize = 1875;

pub async fn read_record<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut len = [0; 4];
    r.read_exact(&mut len).await?;
    let size = u32::from_be_bytes(len) as usize;
    if size == 0 || size > max {
        return Err(Error::new(ErrorKind::InvalidData, "Invalid C0 record size"));
    }
    let mut bytes = vec![0; size];
    r.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn write_record<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<()> {
    w.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    w.write_all(bytes).await?;
    w.flush().await
}

pub async fn read_offer<R: AsyncRead + Unpin>(r: &mut R) -> Result<[u8; 64]> {
    let offer = read_record(r, 68).await?;
    offer
        .strip_prefix(b"C0R1")
        .and_then(|sig| sig.try_into().ok())
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "Invalid C0 reply offer"))
}

pub async fn write_offer<W: AsyncWrite + Unpin>(w: &mut W, signature: &[u8]) -> Result<()> {
    if signature.len() != 64 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Invalid C0 offer signature size",
        ));
    }
    let mut offer = [0u8; 68];
    offer[..4].copy_from_slice(b"C0R1");
    offer[4..].copy_from_slice(signature);
    write_record(w, &offer).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{executor::block_on, io::Cursor};

    #[test]
    fn old_peer_reads_exact_first_record_and_new_peer_can_read_offer_and_reply() {
        block_on(async {
            let data = vec![0xc0; 341];
            let signature = [7u8; 64];
            let mut stream = Cursor::new(Vec::new());
            write_record(&mut stream, &data).await.unwrap();
            write_offer(&mut stream, &signature).await.unwrap();
            let encoded = stream.get_ref();
            assert_eq!(&encoded[345..353], &[0, 0, 0, 68, b'C', b'0', b'R', b'1']);
            stream.set_position(0);
            assert_eq!(read_record(&mut stream, 4096).await.unwrap(), data);
            assert_eq!(read_offer(&mut stream).await.unwrap(), signature);
            let mut response = Cursor::new(Vec::new());
            write_record(&mut response, &[9; 307]).await.unwrap();
            response.set_position(0);
            assert_eq!(
                read_record(&mut response, MAX_REPLY).await.unwrap(),
                vec![9; 307]
            );
        });
    }

    #[test]
    fn missing_or_malformed_optional_offer_and_oversized_reply_fail_closed() {
        block_on(async {
            for bytes in [
                vec![],
                vec![0, 0, 0, 68, 67],
                vec![0xff; 4],
                vec![0; 4],
                vec![0, 0, 0, 4, 67, 48, 82, 49],
            ] {
                assert!(read_offer(&mut Cursor::new(bytes)).await.is_err());
            }
            assert!(read_record(&mut Cursor::new(vec![0, 0, 8, 0]), MAX_REPLY)
                .await
                .is_err());
        });
    }
}
