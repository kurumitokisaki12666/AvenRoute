//! SIP022 UDP state belongs to one relay association. Legacy AEAD is kept separate.
use super::*;
use crate::outbound::shadowsocks::{decode_ss2022_psk, derive_ss2022_subkey};
use aes::cipher::{BlockDecrypt, BlockEncrypt};
use chacha20poly1305::XChaCha20Poly1305;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SS2022 UDP packet")
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

struct Window {
    sid: u64,
    highest: u64,
    bits: u128,
    last: Instant,
}
impl Window {
    fn accept(&mut self, id: u64) -> io::Result<()> {
        if id > self.highest {
            let delta = id - self.highest;
            self.bits = if delta >= 128 { 0 } else { self.bits << delta };
            self.highest = id;
        }
        let offset = self.highest - id;
        if offset >= 128 || self.bits & (1 << offset) != 0 {
            return Err(invalid());
        }
        self.bits |= 1 << offset;
        self.last = Instant::now();
        Ok(())
    }
}
pub(super) struct Session {
    cipher: SsCipher,
    key: Vec<u8>,
    sid: u64,
    next: u64,
    servers: Vec<Window>,
}
impl Session {
    pub(super) fn new(cipher: SsCipher, password: &str) -> io::Result<Self> {
        let key = if cipher.is_2022() {
            if password.contains(':') {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SS2022 UDP identity headers not supported",
                ));
            }
            decode_ss2022_psk(password, cipher.key_len())?
        } else {
            evp_key(password.as_bytes(), cipher.key_len())
        };
        Ok(Self {
            cipher,
            key,
            sid: rand::random(),
            next: 0,
            servers: vec![],
        })
    }
    fn block(&self, h: &mut [u8; 16], encrypt: bool) -> io::Result<()> {
        macro_rules! crypt {
            ($alg:ty) => {{
                let c = <$alg>::new_from_slice(&self.key).map_err(|_| invalid())?;
                if encrypt {
                    c.encrypt_block(h.into())
                } else {
                    c.decrypt_block(h.into())
                }
            }};
        }
        match self.cipher {
            SsCipher::Blake3Aes128Gcm => crypt!(aes::Aes128),
            SsCipher::Blake3Aes256Gcm => crypt!(aes::Aes256),
            _ => return Err(invalid()),
        }
        Ok(())
    }
    fn aes(&self, h: &[u8; 16], data: &mut Vec<u8>, encrypt: bool) -> io::Result<()> {
        let sub = derive_ss2022_subkey(&self.key, &h[..8], self.key.len());
        macro_rules! crypt {
            ($alg:ty) => {{
                let c = <$alg>::new_from_slice(&sub).map_err(|_| invalid())?;
                if encrypt {
                    c.encrypt_in_place(h[4..].into(), b"", data)
                } else {
                    c.decrypt_in_place(h[4..].into(), b"", data)
                }
            }};
        }
        match self.cipher {
            SsCipher::Blake3Aes128Gcm => crypt!(Aes128Gcm),
            SsCipher::Blake3Aes256Gcm => crypt!(Aes256Gcm),
            _ => return Err(invalid()),
        }
        .map_err(|_| invalid())
    }
    pub(super) fn send(&mut self, target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
        if !self.cipher.is_2022() {
            return seal_ss_with_key(self.cipher, &self.key, target, payload);
        }
        let mut h = [0; 16];
        h[..8].copy_from_slice(&self.sid.to_be_bytes());
        h[8..].copy_from_slice(&self.next.to_be_bytes());
        self.next = self.next.checked_add(1).ok_or_else(invalid)?;
        let mut data = vec![0];
        data.extend(now()?.to_be_bytes());
        data.extend([0, 0]);
        encode_socks_addr(&mut data, target)?;
        data.extend_from_slice(payload);
        self.encode(h, data)
    }
    fn encode(&self, mut h: [u8; 16], mut data: Vec<u8>) -> io::Result<Vec<u8>> {
        let mut out = if self.cipher == SsCipher::Blake3ChaCha20Poly1305 {
            let nonce = rand::random::<[u8; 24]>();
            data.splice(..0, h);
            XChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|_| invalid())?
                .encrypt_in_place((&nonce).into(), b"", &mut data)
                .map_err(|_| invalid())?;
            nonce.to_vec()
        } else {
            self.aes(&h, &mut data, true)?;
            self.block(&mut h, true)?;
            h.to_vec()
        };
        out.extend(data);
        Ok(out)
    }
    pub(super) fn recv(&mut self, pkt: &[u8]) -> io::Result<Vec<u8>> {
        if !self.cipher.is_2022() {
            return open_ss_with_key(self.cipher, &self.key, pkt);
        }
        if pkt.len() < 51 {
            return Err(invalid());
        }
        let mut h = [0; 16];
        let data = if self.cipher == SsCipher::Blake3ChaCha20Poly1305 {
            let mut d = pkt[24..].to_vec();
            XChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|_| invalid())?
                .decrypt_in_place(pkt[..24].into(), b"", &mut d)
                .map_err(|_| invalid())?;
            h.copy_from_slice(d.get(..16).ok_or_else(invalid)?);
            d.split_off(16)
        } else {
            h.copy_from_slice(&pkt[..16]);
            self.block(&mut h, false)?;
            let mut d = pkt[16..].to_vec();
            self.aes(&h, &mut d, false)?;
            d
        };
        if data.len() < 19 || data[0] != 1 || data[9..17] != self.sid.to_be_bytes() {
            return Err(invalid());
        }
        let num = |b: &[u8]| b.try_into().map(u64::from_be_bytes).map_err(|_| invalid());
        if now()?.abs_diff(num(&data[1..9])?) > 30 {
            return Err(invalid());
        }
        let payload = data
            .get(19 + usize::from(u16::from_be_bytes([data[17], data[18]]))..)
            .ok_or_else(invalid)?;
        let offset = socks_addr_len(payload)?;
        let sid = num(&h[..8])?;
        let id = num(&h[8..])?;
        if sid == self.sid {
            return Err(invalid());
        }
        if let Some(w) = self.servers.iter_mut().find(|w| w.sid == sid) {
            w.accept(id)?
        } else {
            self.servers
                .retain(|w| w.last.elapsed() < Duration::from_secs(60));
            if self.servers.len() >= 2 {
                return Err(invalid());
            }
            self.servers.push(Window {
                sid,
                highest: id,
                bits: 1,
                last: Instant::now(),
            });
        }
        Ok(payload[offset..].to_vec())
    }
}
#[test]
fn reply_validation_and_replay() {
    use base64::Engine;
    for cipher in [
        SsCipher::Blake3Aes128Gcm,
        SsCipher::Blake3Aes256Gcm,
        SsCipher::Blake3ChaCha20Poly1305,
    ] {
        let mut s = Session::new(
            cipher,
            &base64::engine::general_purpose::STANDARD.encode(vec![7; cipher.key_len()]),
        )
        .unwrap();
        let mut r = vec![1];
        r.extend(now().unwrap().to_be_bytes());
        r.extend(s.sid.to_be_bytes());
        r.extend([0, 0, 1, 127, 0, 0, 1, 0, 53, 42]);
        let mut h = [0; 16];
        h[..8].copy_from_slice(&(!s.sid).to_be_bytes());
        let mut p = s.encode(h, r).unwrap();
        for n in 0..p.len() {
            assert!(s.recv(&p[..n]).is_err())
        }
        assert_eq!(s.recv(&p).unwrap(), [42]);
        assert!(s.recv(&p).is_err());
        p[0] ^= 1;
        assert!(s.recv(&p).is_err());
    }
}
