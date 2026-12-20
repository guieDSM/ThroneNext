//! Authenticated per-record envelopes. OS key storage lives in throne-sys.
#![forbid(unsafe_code)]
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use serde::{Serialize, de::DeserializeOwned};
use throne_model::{Error, MAX_FRAME, Result};
use zeroize::Zeroizing;

const NONCE: usize = 24;
const BAD: Error = Error::SecretProtection;

pub struct Vault(Zeroizing<[u8; 32]>);

impl Vault {
    pub fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self(key)
    }
    pub fn ephemeral() -> Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *key).map_err(|_| BAD)?;
        Ok(Self(key))
    }
    pub fn seal<T: Serialize + ?Sized>(&self, scope: &str, id: i64, record: &T) -> Result<Vec<u8>> {
        let msg = Zeroizing::new(serde_json::to_vec(record).map_err(|_| BAD)?);
        if msg.len() > MAX_FRAME {
            return Err(Error::LimitExceeded);
        }
        let mut data = Vec::with_capacity(NONCE + 16 + msg.len());
        data.resize(NONCE, 0);
        getrandom::fill(&mut data).map_err(|_| BAD)?;
        let aad = format!("throne/1/{scope}/{id}");
        let bytes = XChaCha20Poly1305::new((&*self.0).into())
            .encrypt(
                XNonce::from_slice(&data),
                Payload {
                    msg: &msg,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| BAD)?;
        data.extend_from_slice(&bytes);
        Ok(data)
    }

    pub fn open<T: DeserializeOwned>(&self, scope: &str, id: i64, data: &[u8]) -> Result<T> {
        let bytes = self.open_json(scope, id, data)?;
        serde_json::from_slice(&bytes).map_err(|_| BAD)
    }

    /// Authenticate before exposing even a short preview of a stored document.
    pub fn open_json(&self, scope: &str, id: i64, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !(NONCE + 16..=NONCE + 16 + MAX_FRAME).contains(&data.len()) {
            return Err(BAD);
        }
        let (nonce, msg) = data.split_at(NONCE);
        let aad = format!("throne/1/{scope}/{id}");
        let bytes = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.0).into())
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| BAD)?,
        );
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn envelopes_are_randomized_and_bound_to_record() {
        let v = Vault::ephemeral().unwrap();
        let data = v.seal("group", 7, "fixture").unwrap();
        assert_ne!(data, v.seal("group", 7, "fixture").unwrap());
        assert_eq!(v.open::<String>("group", 7, &data).unwrap(), "fixture");
        for (scope, id) in [("profile", 7), ("group", 8)] {
            assert_eq!(v.open::<String>(scope, id, &data), Err(BAD));
        }
        assert_eq!(v.open::<String>("group", 7, &data[..24]), Err(BAD));
        assert_eq!(
            Vault::ephemeral()
                .unwrap()
                .open::<String>("group", 7, &data),
            Err(BAD)
        );
    }
}
