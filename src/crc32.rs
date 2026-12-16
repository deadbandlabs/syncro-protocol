//! Incremental reflected IEEE 802.3 CRC-32, shared by preset blobs and XFER
//!
//! Bitwise form avoids 256-entry table for infrequent use
//!
//! `no_std`, dependency-free, allocation-free

/// Incremental reflected IEEE 802.3 CRC-32 matching `zlib.crc32`
#[derive(Debug, Clone, Copy)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    /// Continue from a finalized prefix CRC
    ///
    /// XFER resume calls this with finalized CRC of `data[..offset]`
    /// already hashed with [`crc32`] or equivalent
    pub fn resume_from(finalized: u32) -> Self {
        Self(!finalized)
    }

    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            let byte = b as u32;
            self.0 ^= byte;
            let poly: u32 = 0xEDB8_8320;
            for _ in 0..8 {
                if self.0 & 1 == 0 {
                    self.0 >>= 1;
                } else {
                    self.0 = (self.0 >> 1) ^ poly;
                }
            }
        }
    }

    /// Return current CRC without consuming state
    pub fn finalize(&self) -> u32 {
        !self.0
    }
}

/// One-shot CRC-32 of a byte slice
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(data);
    c.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_from_matches_one_shot() {
        let data = b"prefix-and-suffix-data";
        let whole = crc32(data);
        let prefix = crc32(&data[..7]);
        let mut c = Crc32::resume_from(prefix);
        c.update(&data[7..]);
        assert_eq!(c.finalize(), whole);
    }

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);

        let mut c = Crc32::new();
        c.update(b"12345");
        c.update(b"6789");
        assert_eq!(c.finalize(), 0xCBF4_3926);
    }
}
