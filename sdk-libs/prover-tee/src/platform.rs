use std::fmt;

use serde::{Deserialize, Serialize};

use super::{
    nitro::{Nitro, NitroEvidence, NitroIdentity, NitroPolicy},
    verify::{Claims, Measured, Trust},
    TeeError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Platform {
    AwsNitro,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform")]
#[non_exhaustive]
pub enum PlatformPolicy {
    #[serde(rename = "aws-nitro")]
    AwsNitro(NitroPolicy),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformIdentity {
    AwsNitro(NitroIdentity),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "platform", content = "evidence")]
pub(super) enum Evidence {
    #[serde(rename = "aws-nitro")]
    AwsNitro(NitroEvidence),
}

/// The vendor roots evidence chains to; a test may trust its own.
pub struct Anchors {
    pub nitro: &'static [u8],
}

impl Anchors {
    pub const PRODUCTION: Self = Self {
        nitro: Nitro::ANCHORS,
    };
}

impl Platform {
    /// The wire `platform` tag.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsNitro => "aws-nitro",
        }
    }
}

impl PlatformPolicy {
    pub fn platform(&self) -> Platform {
        match self {
            Self::AwsNitro(_) => Platform::AwsNitro,
        }
    }
}

impl PlatformIdentity {
    pub fn platform(&self) -> Platform {
        match self {
            Self::AwsNitro(_) => Platform::AwsNitro,
        }
    }

    pub(super) fn check(
        &self,
        pins: &PlatformPolicy,
        claims: &Claims<'_>,
    ) -> Result<(), TeeError> {
        match (self, pins) {
            (Self::AwsNitro(found), PlatformPolicy::AwsNitro(pins)) => {
                Nitro::check(found, pins, claims)
            }
        }
    }

    pub(super) fn image_id(&self) -> Vec<u8> {
        match self {
            Self::AwsNitro(found) => Nitro::image_id(found),
        }
    }
}

impl Evidence {
    pub(super) fn platform(&self) -> Platform {
        match self {
            Self::AwsNitro(_) => Platform::AwsNitro,
        }
    }

    pub(super) fn inspect(
        self,
        trust: Trust<'_>,
    ) -> Result<Measured<PlatformIdentity>, TeeError> {
        match self {
            Self::AwsNitro(evidence) => {
                Nitro::inspect(evidence, trust.anchors.nitro, trust.now_secs)
                    .map(|measured| measured.map(PlatformIdentity::AwsNitro))
            }
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
