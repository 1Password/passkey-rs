use serde::{Deserialize, Serialize};
use url::Url;

use crate::utils::serde::ignore_unknown_vec;

/// The payload hosted by a relying party to augment their WebAuthn experience.
#[derive(Debug, Serialize, Deserialize)]
pub struct WellKnown {
    /// Should the relying party wish to re-use an rpId accross multiple origin domains
    /// that otherwise would not pass validation for a webauthn ceremony.
    ///
    /// To learn more please see refer to
    /// [WebAuthn level 3 - 5.11 Using Web Authentication across related origins][1]
    ///
    /// Entries that are not valid URLs are ignored.
    ///
    /// [1]: https://w3c.github.io/webauthn/#sctn-validating-relation-origin
    #[serde(deserialize_with = "ignore_unknown_vec")]
    pub origins: Vec<Url>,
}
