//! Types and helpers for YubiKey PIV card access.

/// Heuristic to determine if the yubikey needs to be reconnected.
pub fn is_session_fatal(err: &yubikey::Error) -> bool {
    matches!(err, yubikey::Error::PcscError { .. })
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
