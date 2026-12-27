//! الدرس 11.3: مُوقِّع `rustls` مخصّص حقيقي (`SigningKey` + `Signer`) يوقّع مصافحة `TLS 1.3`
//! (`CertificateVerify`) فعليًا بخوارزمية `Ed25519` دون تصدير المفتاح الخام.

use core::fmt;
use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// مقبض مفتاح `Ed25519` مخصّص لخادم `rustls` يوقّع رسائل مصافحة `TLS 1.3` فعليًا.
///
/// يحجب المفتاح الخاص في `Debug` ولا يقدّم أي دالة لتصدير بايتاته الخام، ويُصفَّر المفتاح
/// تلقائيًا عند `Drop` بفضل ميزة `zeroize` المفعَّلة على `ed25519-dalek`.
pub struct VaultEd25519Key {
    label: &'static str,
    signing_key: Arc<Ed25519SigningKey>,
}

impl fmt::Debug for VaultEd25519Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEd25519Key")
            .field("label", &self.label)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl VaultEd25519Key {
    /// ينشئ مقبض توقيع `rustls` مرتبطًا بمفتاح `Ed25519` داخل خزنة معزولة.
    pub fn new(label: &'static str, signing_key: Ed25519SigningKey) -> Self {
        Self {
            label,
            signing_key: Arc::new(signing_key),
        }
    }

    /// تسمية المفتاح داخل الخزنة.
    #[inline]
    pub const fn label(&self) -> &'static str {
        self.label
    }
}

struct VaultEd25519Signer {
    signing_key: Arc<Ed25519SigningKey>,
}

impl fmt::Debug for VaultEd25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEd25519Signer")
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl Signer for VaultEd25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let signature = self.signing_key.sign(message);
        Ok(signature.to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl SigningKey for VaultEd25519Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| {
            Box::new(VaultEd25519Signer {
                signing_key: Arc::clone(&self.signing_key),
            }) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}
