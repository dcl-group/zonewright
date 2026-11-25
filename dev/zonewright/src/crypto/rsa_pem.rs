//! Reading an RSA private key from PEM, shared by the signers that use a service-account key:
//! [`Ps256Key`](super::Ps256Key) (Yandex Cloud) and [`Rs256Key`](super::Rs256Key) (Google Cloud
//! DNS). The PEM armor is read by the crate's own reader (`http::pem`), which holds the base64
//! text of the key and the DER decoded from it only in wiped buffers.

use aws_lc_rs::signature::RsaKeyPair;

use super::KeyError;
use crate::http::pem::{KeyLabel, private_key_der};

/// The RSA key of the first private-key section of a PEM document: "PRIVATE KEY" (PKCS#8) or
/// "RSA PRIVATE KEY" (PKCS#1); text before the section and sections of other labels are ignored.
/// Errors never contain key material.
///
/// An "EC PRIVATE KEY" section, a PKCS#8 key of another algorithm and an RSA key outside 2048 to
/// 8192 bits are [`KeyError::UnsupportedKey`]; text without a decodable private-key section is
/// [`KeyError::Pem`].
pub(super) fn rsa_key_pair(pem: &str) -> Result<RsaKeyPair, KeyError> {
    let (label, der) = private_key_der(pem.as_bytes()).map_err(|_| KeyError::Pem)?;
    // The backend copies the key into its own object; `der` is wiped when it is dropped.
    match label {
        KeyLabel::Pkcs8 => RsaKeyPair::from_pkcs8(&der).map_err(|_| KeyError::UnsupportedKey),
        KeyLabel::Pkcs1 => RsaKeyPair::from_der(&der).map_err(|_| KeyError::UnsupportedKey),
        KeyLabel::Sec1 => Err(KeyError::UnsupportedKey),
    }
}
