//! Versioned H-packet payload codecs. Numeric timestamps are integer milliseconds.
//! The caller authenticates public packet digests and supplies canonical header AAD.
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use tsz::{
    stream::{BufferedReader, BufferedWriter, Read},
    DataPoint, Encode, StdEncoder,
};

/// Maximum stored packet, including the nonce and authentication tag if encrypted.
pub const MAX_PACKET: usize = 128 * 1024;
const MAX_POINTS: usize = 1_000;
const NONCE_TAG: usize = 12 + 16;
const OPAQUE: u8 = 0x10;
const RAW: u8 = 0x11;
const GORILLA: u8 = 0x12;

/// One numeric stream, or opaque pre-framed bytes.
#[derive(Debug, PartialEq)]
pub enum Body {
    Numeric(Vec<(u64, f64)>),
    Opaque(Vec<u8>),
}

/// Wrap bytes as an opaque payload. Upstream must apply per-reading limits.
pub fn encode_opaque(bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!((1..MAX_PACKET).contains(&bytes.len()), "opaque size");
    Ok([&[OPAQUE][..], bytes].concat())
}

/// Use Gorilla only when timestamps fit its delta range and the encoding saves space.
pub fn encode_numeric(points: &[(u64, f64)]) -> Result<Vec<u8>> {
    ensure!((1..=MAX_POINTS).contains(&points.len()), "point count");
    ensure!(points.iter().all(|p| p.1.is_finite()), "non-finite sample");
    let mut out = vec![RAW];
    out.extend_from_slice(&(points.len() as u16).to_be_bytes());
    if points.windows(2).all(|p| {
        p[1].0
            .checked_sub(p[0].0)
            .is_some_and(|d| d <= i32::MAX as u64)
    }) {
        let mut enc = StdEncoder::new(points[0].0, BufferedWriter::new());
        for &(t, v) in points {
            enc.encode(DataPoint::new(t, v));
        }
        let stream = enc.close();
        if stream.len() < 16 * points.len() {
            out[0] = GORILLA;
            out.extend_from_slice(&stream);
            return Ok(out);
        }
    }
    for (t, v) in points {
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&v.to_be_bytes());
    }
    Ok(out)
}

/// Decode one body. The numeric limit bounds decoded output to 16,000 bytes.
pub fn decode(bytes: &[u8]) -> Result<Body> {
    ensure!(
        (2..=MAX_PACKET).contains(&bytes.len()),
        "invalid packet size"
    );
    if bytes[0] == OPAQUE {
        return Ok(Body::Opaque(bytes[1..].to_vec()));
    }
    ensure!(bytes.len() >= 3, "truncated count");
    let count = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
    ensure!((1..=MAX_POINTS).contains(&count), "point count");
    let data = &bytes[3..];
    let mut points = Vec::with_capacity(count);
    match bytes[0] {
        RAW => {
            ensure!(data.len() == 16 * count, "invalid raw length");
            for sample in data.chunks_exact(16) {
                let t = u64::from_be_bytes(sample[..8].try_into()?);
                let v = f64::from_be_bytes(sample[8..].try_into()?);
                ensure!(v.is_finite(), "non-finite sample");
                points.push((t, v));
            }
        }
        GORILLA => {
            ensure!(data.len() < 16 * count, "invalid compressed length");
            read_gorilla(data, count, &mut points)?;
            // Reject noncanonical windows, bogus end marker, trailing bits and truncation.
            ensure!(encode_numeric(&points)? == bytes, "noncanonical stream");
        }
        _ => bail!("unknown codec"),
    }
    Ok(Body::Numeric(points))
}

// tsz 0.1.4 StdDecoder does unchecked arithmetic on untrusted widths and timestamps.
// Use its bounded bit reader and check each transition before shifting or advancing.
fn read_gorilla(data: &[u8], count: usize, out: &mut Vec<(u64, f64)>) -> Result<()> {
    let mut bits = BufferedReader::new(data.into());
    let mut t = bits.read_bits(64)?;
    ensure!(bits.read_bits(15)? == 0, "initial offset");
    let mut value = bits.read_bits(64)?;
    out.push((t, f64::from_bits(value)));
    let mut delta = 0i64;
    let mut window = None;
    for _ in 1..count {
        let mut prefix = 0;
        while prefix < 4 && bits.read_bits(1)? != 0 {
            prefix += 1;
        }
        if prefix != 0 {
            let width = [0, 7, 9, 12, 32][prefix];
            let encoded = bits.read_bits(width)? as i64;
            ensure!(encoded != 0, "unexpected terminator");
            let change = if encoded > 1i64 << (width - 1) {
                encoded - (1i64 << width)
            } else {
                encoded
            };
            delta += change;
            ensure!((0..=i32::MAX as i64).contains(&delta), "invalid time delta");
        }
        t = t.checked_add(delta as u64).context("time overflow")?;
        if bits.read_bits(1)? != 0 {
            if bits.read_bits(1)? != 0 {
                let leading = bits.read_bits(6)? as u32;
                let width = bits.read_bits(6)? as u32 + 1;
                ensure!(leading + width <= 64, "invalid XOR window");
                window = Some((width, 64 - leading - width));
            }
            let (width, shift) = window.context("missing XOR window")?;
            value ^= bits.read_bits(width)? << shift;
        }
        out.push((t, f64::from_bits(value)));
    }
    Ok(())
}

/// Seal a private packet. Reserve a unique nonce durably before calling for each new packet.
/// Never reuse a nonce under the same key, even following restart or rollback.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !aad.is_empty() && (1..=MAX_PACKET - NONCE_TAG).contains(&bytes.len()),
        "private packet size or AAD"
    );
    let cipher = Aes256Gcm::new(key.into());
    let ciphertext = cipher
        .encrypt(nonce.into(), Payload { msg: bytes, aad })
        .map_err(|_| anyhow!("seal failed"))?;
    Ok([nonce.as_slice(), &ciphertext].concat())
}

/// Authenticate the expected header and stored packet bytes before decoding private data.
pub fn open(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !aad.is_empty() && (NONCE_TAG + 1..=MAX_PACKET).contains(&bytes.len()),
        "private packet size or AAD"
    );
    let (nonce, msg) = bytes.split_at(12);
    Aes256Gcm::new(key.into())
        .decrypt(nonce.into(), Payload { msg, aad })
        .map_err(|_| anyhow!("packet authentication failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gorilla_roundtrip_and_bounds() {
        let series: Vec<_> = (0..1_000u64)
            .map(|i| (1_750_000_000_000 + i * 1_000, 20.0 + (i % 7) as f64 / 8.))
            .collect();
        let data = encode_numeric(&series).unwrap();
        assert_eq!(data[0], GORILLA);
        println!("{} vs 16003 bytes", data.len());
        assert_eq!(decode(&data).unwrap(), Body::Numeric(series));
        for n in [0, 1, 2, 3, 4, 8, 17, data.len() / 2, data.len() - 1] {
            assert!(decode(&data[..n]).is_err());
        }
        let mut bad = data.clone();
        bad.push(0);
        assert!(decode(&bad).is_err());
        assert!(encode_numeric(&[(0, 1.); 1001]).is_err());
        assert!(encode_numeric(&[(0, f64::NAN)]).is_err());
        assert!(decode(&[GORILLA, 0xff, 0xff]).is_err());
        assert!(decode(&[0xff, 0, 1, 0]).is_err());
        assert!(encode_opaque(&vec![1; MAX_PACKET]).is_err());
    }
    #[test]
    fn raw_and_opaque_fallback() {
        for values in [
            vec![(0, 0.)],
            vec![(u64::MAX, 0.), (1, -1.)],
            vec![(1, 0.), (u64::MAX, -1.)],
        ] {
            let payload = encode_numeric(&values).unwrap();
            assert_eq!(payload[0], RAW);
            assert_eq!(decode(&payload).unwrap(), Body::Numeric(values));
        }
        let blob = b"\0\xffopaque";
        assert_eq!(
            decode(&encode_opaque(blob).unwrap()).unwrap(),
            Body::Opaque(blob.to_vec())
        );
    }
    #[test]
    fn gorilla_delta_boundaries_and_hostile_headers() {
        let mut t = 0;
        let mut values = vec![(t, -0.0)];
        for step in [0, 64, 1, 257, 2, 2050, 3, 3000, 0, i32::MAX as u64, 0] {
            t += step;
            values.push((t, 0.0));
        }
        let data = encode_numeric(&values).unwrap();
        assert_eq!(data[0], GORILLA);
        assert_eq!(decode(&data).unwrap(), Body::Numeric(values));
        for i in 3..data.len() {
            let mut mutated = data.clone();
            mutated[i] = 0xff;
            let _ = decode(&mutated);
        }
    }
    #[test]
    fn private_access() {
        let plain = encode_numeric(&[(5, 1.0); 10]).unwrap();
        let aad = b"network/colony/hive/topic/epoch/sequence";
        let key = [42; 32];
        let mut stored = seal(&key, &[4; 12], aad, &plain).unwrap();
        assert_eq!(open(&key, aad, &stored).unwrap(), plain);
        assert!(open(&key, b"other", &stored).is_err());
        assert!(open(&[43; 32], aad, &stored).is_err());
        stored[13] ^= 1;
        assert!(open(&key, aad, &stored).is_err());
        assert!(open(&key, aad, &stored[..15]).is_err());
        assert!(seal(&key, &[5; 12], aad, &vec![0; MAX_PACKET]).is_err());
    }
}
