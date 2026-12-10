//! Types and helpers for YubiKey PIV card access.

use yubikey::piv::SlotId;
use yubikey::{Certificate, Context, YubiKey};

/// Errors from opening the YubiKey.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("no YubiKey is connected")]
    NotFound,
    #[error("could not open the YubiKey: {0}")]
    Open(#[from] yubikey::Error),
}

/// Open the first YubiKey returned by PC/SC enumeration.
///
/// # Errors
/// Returns [`OpenError::NotFound`] if enumeration finds no YubiKey, or
/// [`OpenError::Open`] if enumeration or opening fails.
pub fn open_first_yubikey() -> Result<YubiKey, OpenError> {
    Ok(Context::open()?
        .iter()?
        .next()
        .ok_or(OpenError::NotFound)?
        .open()?)
}

/// Heuristic to determine if the yubikey needs to be reconnected.
pub fn is_session_fatal(err: &yubikey::Error) -> bool {
    matches!(err, yubikey::Error::PcscError { .. })
}

/// Error from reading a PIV slot certificate.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("could not read certificate from slot 0x{slot:02x}: {source}")]
pub struct CertReadError {
    /// PIV slot identifier byte that failed the certificate read.
    pub slot: u8,
    /// Underlying YubiKey card error.
    pub source: yubikey::Error,
}

impl CertReadError {
    /// Return `true` when this error means the PC/SC connection is lost.
    pub fn is_disconnected(&self) -> bool {
        is_session_fatal(&self.source)
    }
}

/// Read the certificate stored in `slot`.
///
/// # Errors
/// Returns [`CertReadError`] if the card command fails.
pub fn read_cert(yubikey: &mut YubiKey, slot: SlotId) -> Result<Certificate, CertReadError> {
    Certificate::read(yubikey, slot).map_err(|source| CertReadError {
        slot: slot.into(),
        source,
    })
}

/// PIN verification errors.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PinError {
    #[error("YubiKey disconnected: {0}")]
    Disconnected(#[source] yubikey::Error),
    #[error("wrong PIN ({tries} tries remaining)")]
    Wrong { tries: u8 },
    #[error("PIN is locked")]
    Locked,
    #[error("could not verify PIN: {0}")]
    Rejected(#[source] yubikey::Error),
}

impl PinError {
    /// Return `true` when this error means the PC/SC connection is lost.
    pub fn is_disconnected(&self) -> bool {
        matches!(self, PinError::Disconnected(_))
    }
}

impl From<yubikey::Error> for PinError {
    fn from(e: yubikey::Error) -> Self {
        match e {
            e if is_session_fatal(&e) => PinError::Disconnected(e),
            yubikey::Error::WrongPin { tries } => PinError::Wrong { tries },
            yubikey::Error::PinLocked => PinError::Locked,
            e => PinError::Rejected(e),
        }
    }
}
