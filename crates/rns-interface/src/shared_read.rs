//! One read buffer per thread for every stream connection.

use std::cell::RefCell;
use std::pin::Pin;
use std::task::{Poll, ready};

use tokio::io::{AsyncRead, ReadBuf};

/// The most one read takes.
const READ_LEN: usize = 64 * 1024;

thread_local! {
    static BUFFER: RefCell<Box<[u8]>> = RefCell::new(vec![0; READ_LEN].into_boxed_slice());
}

/// `AsyncReadExt::read` that borrows its buffer only once bytes have arrived,
/// so an idle connection holds none. Returns what `take` makes of them, or
/// `None` at the end of the stream. Cancel safe, like `read`.
pub(crate) async fn read_with<R, T>(
    reader: &mut R,
    mut take: impl FnMut(&[u8]) -> T,
) -> std::io::Result<Option<T>>
where
    R: AsyncRead + Unpin,
{
    std::future::poll_fn(|cx| {
        BUFFER.with_borrow_mut(|buffer| {
            let mut read = ReadBuf::new(buffer);
            ready!(Pin::new(&mut *reader).poll_read(cx, &mut read))?;
            Poll::Ready(Ok(match read.filled() {
                [] => None,
                bytes => Some(take(bytes)),
            }))
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn connections_on_one_thread_keep_their_own_bytes() {
        let (mut a_in, mut a_out) = tokio::io::duplex(READ_LEN * 2);
        let (mut b_in, mut b_out) = tokio::io::duplex(READ_LEN * 2);
        let long = vec![1u8; READ_LEN + 10];
        a_in.write_all(&long).await.unwrap();
        b_in.write_all(&[2, 3]).await.unwrap();
        drop((a_in, b_in));

        let mut a = Vec::new();
        let mut b = Vec::new();
        loop {
            let (more_a, more_b) = tokio::join!(
                read_with(&mut a_out, |bytes| a.extend_from_slice(bytes)),
                read_with(&mut b_out, |bytes| b.extend_from_slice(bytes)),
            );
            if more_a.unwrap().is_none() && more_b.unwrap().is_none() {
                break;
            }
        }
        assert_eq!(a, long);
        assert_eq!(b, [2, 3]);
    }

    #[tokio::test]
    async fn waiting_for_bytes_holds_no_buffer() {
        let (_input, mut output) = tokio::io::duplex(16);
        let waiting = read_with(&mut output, <[u8]>::to_vec);
        assert!(std::mem::size_of_val(&waiting) < 256);
    }
}
