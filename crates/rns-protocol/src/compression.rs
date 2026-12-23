use std::io::{Read, Write};

/// Maximum size for auto-compression (64 MiB).
pub const AUTO_COMPRESS_MAX_SIZE: usize = 67_108_864;

/// bzip2 works in 100 kB blocks times its level, and takes about 8 times that
/// in memory to compress and 4 to decompress.
const LEVEL_BYTES: usize = 100_000;
const MAX_LEVEL: usize = 9;
/// Past this much data, a look at samples decides whether to compress at all.
const SAMPLED_FROM: usize = 256 * 1024;
const SAMPLES: usize = 8;
const SAMPLE_BYTES: usize = 8 * 1024;

/// The lowest level that takes `len` bytes in one block, as level 9 would: the
/// output is Python's `bz2.compress` but for the header's digit. bzip2's first
/// step can grow data by a quarter, and it keeps 19 bytes of a block free.
fn level_for(len: usize) -> u32 {
    let block = len.saturating_add(len / 4 + 1).saturating_add(19);
    block.div_ceil(LEVEL_BYTES).clamp(1, MAX_LEVEL) as u32
}

/// Compress `data` with bzip2, to the size Python's `bz2.compress` does.
pub fn bz2_compress(data: &[u8]) -> Result<Vec<u8>, CompressionError> {
    let level = bzip2::Compression::new(level_for(data.len()));
    let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), level);
    encoder
        .write_all(data)
        .map_err(|_| CompressionError::CompressFailed)?;
    encoder
        .finish()
        .map_err(|_| CompressionError::CompressFailed)
}

/// Whether compressing `data` is worth its 7.6 MB: photos, recordings and
/// archives never shrink. Any sample that does speaks for the whole.
fn worth_compressing(data: &[u8]) -> bool {
    if data.len() < SAMPLED_FROM {
        return true;
    }
    let step = (data.len() - SAMPLE_BYTES) / (SAMPLES - 1);
    (0..SAMPLES).any(|index| {
        let sample = &data[index * step..][..SAMPLE_BYTES];
        bz2_compress(sample).is_ok_and(|small| small.len() < sample.len())
    })
}

/// Decompress bzip2 `data`, checking `max_size` after each 8192-byte read.
///
/// Decoding stops when accumulated output exceeds the limit, at most one read
/// chunk beyond it. This is an output-length check, not a strict bound on peak
/// allocation or decoder working memory.
pub fn bz2_decompress(data: &[u8], max_size: usize) -> Result<Vec<u8>, CompressionError> {
    let mut decoder = bzip2::read::BzDecoder::new(data);
    let mut output = Vec::new();

    let mut buf = [0u8; 8192];
    loop {
        let n = decoder
            .read(&mut buf)
            .map_err(|_| CompressionError::DecompressFailed)?;
        if n == 0 {
            break;
        }
        output.extend_from_slice(&buf[..n]);
        if output.len() > max_size {
            return Err(CompressionError::DecompressedTooLarge);
        }
    }

    Ok(output)
}

/// Compress opportunistically: return the bzip2 output only when it actually
/// shrinks the buffer. The boolean reports which variant was chosen so the
/// caller can set the `compressed` wire flag.
pub fn try_compress(data: &[u8]) -> (Vec<u8>, bool) {
    match compress_if_smaller(data) {
        Some(compressed) => (compressed, true),
        None => (data.to_vec(), false),
    }
}

/// [`try_compress`] without a copy of what does not shrink.
pub(crate) fn compress_if_smaller(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > AUTO_COMPRESS_MAX_SIZE || !worth_compressing(data) {
        return None;
    }
    let compressed = bz2_compress(data).ok()?;
    (compressed.len() < data.len()).then_some(compressed)
}

#[derive(Debug, thiserror::Error)]
pub enum CompressionError {
    #[error("bz2 compression failed")]
    CompressFailed,
    #[error("bz2 decompression failed")]
    DecompressFailed,
    #[error("decompressed data exceeds size limit")]
    DecompressedTooLarge,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize) -> Vec<u8> {
        rns_crypto::random::random_bytes(len)
    }

    fn at_level_9(data: &[u8]) -> Vec<u8> {
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn a_lower_level_differs_from_pythons_only_in_the_header() {
        // Runs of four are what bzip2's first step makes longest.
        let runs = |len: usize| (0..len).map(|at| (at / 4 % 251) as u8).collect::<Vec<_>>();
        for len in [
            0, 1, 200, 6_000, 79_983, 79_984, 100_000, 400_000, 719_000, 950_000,
        ] {
            for data in [noise(len), runs(len), vec![7; len]] {
                let ours = bz2_compress(&data).unwrap();
                let mut python = at_level_9(&data);
                assert!(ours[3] <= python[3]);
                python[3] = ours[3];
                assert_eq!(ours, python, "{len}");
            }
        }
        assert_eq!((level_for(6_000), level_for(950_000)), (1, 9));
    }

    #[test]
    fn a_large_file_is_compressed_only_if_part_of_it_shrinks() {
        let photo = noise(950_000);
        assert!(!worth_compressing(&photo));
        assert_eq!(try_compress(&photo), (photo.clone(), false));
        let mut document = photo;
        document[300_000..600_000].fill(b' ');
        let (small, compressed) = try_compress(&document);
        assert!(compressed && small.len() < 700_000);
        assert_eq!(bz2_decompress(&small, document.len()).unwrap(), document);
    }

    #[test]
    fn test_compress_decompress_roundtrip() {
        let data = b"Hello, this is test data for compression!".repeat(100);
        let compressed = bz2_compress(&data).unwrap();
        assert!(compressed.len() < data.len());
        let decompressed = bz2_decompress(&compressed, data.len() * 2).unwrap();
        assert_eq!(decompressed, data);
    }

    #[test]
    fn test_decompress_size_limit() {
        let data = vec![0u8; 10000];
        let compressed = bz2_compress(&data).unwrap();
        let result = bz2_decompress(&compressed, 100);
        assert!(result.is_err());
    }

    #[test]
    fn test_try_compress_beneficial() {
        let data = b"AAAA".repeat(1000);
        let (result, was_compressed) = try_compress(&data);
        assert!(was_compressed);
        assert!(result.len() < data.len());
    }

    #[test]
    fn test_try_compress_not_beneficial() {
        // Short, incompressible input must still return without panicking.
        let data: Vec<u8> = (0..100).map(|i| (i * 37 + 13) as u8).collect();
        let (_result, was_compressed) = try_compress(&data);
        let _ = was_compressed;
    }
}
