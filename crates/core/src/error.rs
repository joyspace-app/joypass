use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidId,
    InvalidCode,
    InvalidPasskey,
    InvalidRequest,
    InvalidLink,
    MalformedAssertion,
    WrongType,
    WrongChallenge,
    WrongOrigin,
    WrongRelyingParty,
    UserNotPresent,
    UserNotVerified,
    BadSignature,
    PasskeyMismatch,
    UnknownPasskey,
    UnconfirmedPasskey,
    RemovedPasskey,
    DuplicatePasskey,
    LastPasskey,
    TooManyChanges,
    RolledBack,
    Expired,
    AlreadyUsed,
    RandomUnavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidId => "invalid JoyPass ID",
            Self::InvalidCode => "invalid passkey code",
            Self::InvalidPasskey => "invalid passkey public key",
            Self::InvalidRequest => "invalid sign-in request",
            Self::InvalidLink => "setup link does not match",
            Self::MalformedAssertion => "malformed passkey response",
            Self::WrongType => "wrong passkey response type",
            Self::WrongChallenge => "passkey response belongs to another request",
            Self::WrongOrigin => "passkey response came from another website",
            Self::WrongRelyingParty => "passkey belongs to another website",
            Self::UserNotPresent => "user presence was not confirmed",
            Self::UserNotVerified => "user was not verified",
            Self::BadSignature => "invalid passkey signature",
            Self::PasskeyMismatch => "passkey does not match the JoyPass ID",
            Self::UnknownPasskey => "passkey is not active",
            Self::UnconfirmedPasskey => "passkey is not confirmed on this server",
            Self::RemovedPasskey => "passkey was removed",
            Self::DuplicatePasskey => "passkey was already used in this JoyPass ID",
            Self::LastPasskey => "the last passkey cannot be removed",
            Self::TooManyChanges => "too many passkey changes",
            Self::RolledBack => "passkey list is older than the one already seen",
            Self::Expired => "request expired",
            Self::AlreadyUsed => "request was already used",
            Self::RandomUnavailable => "system random generator is unavailable",
        })
    }
}

impl std::error::Error for Error {}
