use libsignal_protocol::Aci;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use zkgroup::profiles::{
    ProfileKeyCommitment, ProfileKeyCredentialRequestContext, ProfileKeyVersion,
};

use crate::{
    content::ServiceError,
    push_service::response::{error_mapper, SignalServiceResponse},
    push_service::AvatarWrite,
    utils::{serde_base64, serde_optional_base64},
    websocket::{self, account::DeviceCapabilities, SignalWebSocket},
};

// Signal-Server: controllers/ProfileController.java:158
// (PUT /v1/profile)
error_mapper! {
    write_profile_errors:
        // 403: forbidden, ProfileController.java:189
        FORBIDDEN => PaymentAddressForbidden,
}

/// A donation badge returned by the server on profile fetch.
///
/// Mirrors the JSON shape of Signal-Android's `SignalServiceProfile.Badge`.
/// Display metadata is render-ready (name, description, sprites6 image URLs).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Badge {
    /// Server catalog id (e.g. "BOOSTING").
    #[serde(default)]
    pub id: String,
    /// Badge category string.
    #[serde(default)]
    pub category: String,
    /// Render-ready display name.
    #[serde(default)]
    pub name: String,
    /// Render-ready description.
    #[serde(default)]
    pub description: String,
    /// Sprite image URLs (density-tagged).
    #[serde(default)]
    pub sprites6: Vec<String>,
    /// Expiration epoch millis. Java sends this as BigDecimal.
    #[serde(default)]
    pub expiration: Option<f64>,
    /// Whether the badge is displayed on the profile.
    #[serde(default)]
    pub visible: bool,
    /// Duration badge is valid for, in seconds.
    #[serde(default)]
    pub duration: i64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalServiceProfile {
    #[serde(default, with = "serde_optional_base64")]
    pub identity_key: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub name: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub about: Option<Vec<u8>>,
    #[serde(default, with = "serde_optional_base64")]
    pub about_emoji: Option<Vec<u8>>,

    /// Encrypted. Left out if the requested version isn't the current one.
    #[serde(default, with = "serde_optional_base64")]
    pub payment_address: Option<Vec<u8>>,
    /// Encrypted.
    #[serde(default, with = "serde_optional_base64")]
    pub phone_number_sharing: Option<Vec<u8>>,
    pub avatar: Option<String>,
    pub unidentified_access: Option<String>,

    #[serde(default)]
    pub unrestricted_unidentified_access: bool,

    pub capabilities: DeviceCapabilities,

    /// Donation badges the server reports for this profile.
    #[serde(default)]
    pub badges: Vec<Badge>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SignalServiceProfileWrite<'s> {
    /// Hex-encoded
    version: &'s str,
    #[serde(with = "serde_base64")]
    name: &'s [u8],
    #[serde(with = "serde_base64")]
    about: &'s [u8],
    #[serde(with = "serde_base64")]
    about_emoji: &'s [u8],
    avatar: bool,
    same_avatar: bool,
    #[serde(with = "serde_base64")]
    commitment: &'s [u8],
}

/// Replaces our profile except for the avatar and the badges. The server
/// deletes the fields that are `None`.
///
/// There is no `badgeIds`: without it the server leaves the badges alone,
/// whereas an empty list hides them all.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileWriteKeepingAvatar<'s> {
    /// Hex-encoded
    pub version: &'s str,
    #[serde(with = "serde_base64")]
    pub commitment: &'s [u8],
    #[serde(with = "serde_base64")]
    pub name: &'s [u8],
    #[serde(with = "serde_optional_base64")]
    pub about: Option<&'s [u8]>,
    #[serde(with = "serde_optional_base64")]
    pub about_emoji: Option<&'s [u8]>,
    #[serde(with = "serde_optional_base64")]
    pub payment_address: Option<&'s [u8]>,
    #[serde(with = "serde_optional_base64")]
    pub phone_number_sharing: Option<&'s [u8]>,
    /// With both `true` the server keeps the avatar that it has, if any.
    pub avatar: bool,
    pub same_avatar: bool,
}

/// A request for the credential of a profile key, and the path to send it to.
fn profile_key_credential_request<R: rand::Rng + rand::CryptoRng>(
    csprng: &mut R,
    address: Aci,
    profile_key: zkgroup::profiles::ProfileKey,
    server_public_params: &zkgroup::ServerPublicParams,
) -> Result<(ProfileKeyCredentialRequestContext, String), ServiceError> {
    let mut randomness = [0u8; 32];
    csprng.fill_bytes(&mut randomness);
    let context = server_public_params
        .create_profile_key_credential_request_context(
            randomness,
            address,
            profile_key,
        );
    let request = hex::encode(bincode::serialize(&context.get_request())?);
    let version =
        bincode::serialize(&profile_key.get_profile_key_version(address))?;
    let version =
        std::str::from_utf8(&version).expect("hex encoded profile key version");
    let path = format!(
        "/v1/profile/{}/{}/{}?credentialType=expiringProfileKey",
        address.service_id_string(),
        version,
        request
    );
    Ok((context, path))
}

impl SignalWebSocket<websocket::Identified> {
    pub async fn retrieve_profile_by_id(
        &mut self,
        address: Aci,
        profile_key: Option<zkgroup::profiles::ProfileKey>,
    ) -> Result<SignalServiceProfile, ServiceError> {
        let path = if let Some(key) = profile_key {
            let version =
                bincode::serialize(&key.get_profile_key_version(address))?;
            let version = std::str::from_utf8(&version)
                .expect("hex encoded profile key version");
            format!("/v1/profile/{}/{}", address.service_id_string(), version)
        } else {
            format!("/v1/profile/{}", address.service_id_string())
        };
        // TODO: set locale to en_US
        self.http_request(Method::GET, path)?
            .send()
            .await?
            .service_error_for_status()
            .await?
            .json()
            .await
    }

    /// Needed to add someone to a group.
    pub async fn retrieve_expiring_profile_key_credential<
        R: rand::Rng + rand::CryptoRng,
    >(
        &mut self,
        csprng: &mut R,
        address: Aci,
        profile_key: zkgroup::profiles::ProfileKey,
        server_public_params: &zkgroup::ServerPublicParams,
    ) -> Result<zkgroup::profiles::ExpiringProfileKeyCredential, ServiceError>
    {
        #[derive(Deserialize)]
        struct CredentialProfile {
            #[serde(default, with = "serde_optional_base64")]
            credential: Option<Vec<u8>>,
        }
        let (context, path) = profile_key_credential_request(
            csprng,
            address,
            profile_key,
            server_public_params,
        )?;
        let profile: CredentialProfile = self
            .http_request(Method::GET, path)?
            .send()
            .await?
            .service_error_for_status()
            .await?
            .json()
            .await?;
        let response =
            profile.credential.ok_or(ServiceError::InvalidFrame {
                reason: "no profile key credential in the profile",
            })?;
        let response: zkgroup::profiles::ExpiringProfileKeyCredentialResponse =
            zkgroup::deserialize(&response)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        Ok(
            server_public_params.receive_expiring_profile_key_credential(
                &context,
                &response,
                // Not truncated to the day: zkgroup refuses expiry more than 7 days ahead.
                zkgroup::Timestamp::from_epoch_seconds(now),
            )?,
        )
    }

    /// The profile under `profile_key`, or `None` if that isn't the account's
    /// current one. Only for the current one does the server give out a
    /// credential and the payment address.
    pub(crate) async fn retrieve_current_profile<
        R: rand::Rng + rand::CryptoRng,
    >(
        &mut self,
        csprng: &mut R,
        address: Aci,
        profile_key: zkgroup::profiles::ProfileKey,
        server_public_params: &zkgroup::ServerPublicParams,
    ) -> Result<Option<SignalServiceProfile>, ServiceError> {
        #[derive(Deserialize)]
        struct ProfileAndCredential {
            #[serde(flatten)]
            profile: SignalServiceProfile,
            #[serde(default, with = "serde_optional_base64")]
            credential: Option<Vec<u8>>,
        }
        let (_, path) = profile_key_credential_request(
            csprng,
            address,
            profile_key,
            server_public_params,
        )?;
        let response: ProfileAndCredential = self
            .http_request(Method::GET, path)?
            .send()
            .await?
            .service_error_for_status()
            .await?
            .json()
            .await?;
        // Not verified: that takes time in which the profile may change, and
        // the credential itself isn't used.
        let has_credential =
            response.credential.is_some_and(|bytes| !bytes.is_empty());
        Ok(has_credential.then_some(response.profile))
    }

    /// See [`AccountManager::update_about`][crate::AccountManager::update_about].
    pub(crate) async fn write_profile_keeping_avatar(
        &mut self,
        profile: &ProfileWriteKeepingAvatar<'_>,
    ) -> Result<(), ServiceError> {
        self.http_request(Method::PUT, "/v1/profile")?
            .send_json(profile)
            .await?
            .service_error_for_status_with(write_profile_errors)
            .await?;
        Ok(())
    }

    /// Writes a profile and returns the avatar URL, if one was provided.
    ///
    /// The name, about and emoji fields are encrypted with an [`ProfileCipher`][struct@crate::profile_cipher::ProfileCipher].
    /// See [`AccountManager`][struct@crate::AccountManager] for a convenience method.
    ///
    /// Java equivalent: `writeProfile`
    pub async fn write_profile<'s, C, S>(
        &mut self,
        version: &ProfileKeyVersion,
        name: &[u8],
        about: &[u8],
        emoji: &[u8],
        commitment: &ProfileKeyCommitment,
        avatar: AvatarWrite<&mut C>,
    ) -> Result<Option<String>, ServiceError>
    where
        C: std::io::Read + Send + 's,
        S: AsRef<str>,
    {
        // Bincode is transparent and will return a hex-encoded string.
        let version = bincode::serialize(version)?;
        let version = std::str::from_utf8(&version)
            .expect("profile_key_version is hex encoded string");
        let commitment = bincode::serialize(commitment)?;

        let command = SignalServiceProfileWrite {
            version,
            name,
            about,
            about_emoji: emoji,
            avatar: !matches!(avatar, AvatarWrite::NoAvatar),
            same_avatar: matches!(avatar, AvatarWrite::RetainAvatar),
            commitment: &commitment,
        };

        // XXX this should  be a struct; cfr ProfileAvatarUploadAttributes
        let upload_url: Result<String, _> = self
            .http_request(Method::PUT, "/v1/profile")?
            .send_json(&command)
            .await?
            .service_error_for_status()
            .await?
            .json()
            .await;

        match (upload_url, avatar) {
            (_url, AvatarWrite::NewAvatar(_avatar)) => {
                // FIXME
                unreachable!("Uploading avatar unimplemented");
            },
            // FIXME cleanup when #54883 is stable and MSRV:
            // or-patterns syntax is experimental
            // see issue #54883 <https://github.com/rust-lang/rust/issues/54883> for more information
            (Err(_), AvatarWrite::RetainAvatar)
            | (Err(_), AvatarWrite::NoAvatar) => {
                // OWS sends an empty string when there's no attachment
                Ok(None)
            },
            (Ok(_resp), AvatarWrite::RetainAvatar)
            | (Ok(_resp), AvatarWrite::NoAvatar) => {
                tracing::warn!(
                    "No avatar supplied but got avatar upload URL. Ignoring"
                );
                Ok(None)
            },
        }
    }
}

impl SignalWebSocket<websocket::Unidentified> {
    pub async fn retrieve_profile_avatar(
        &mut self,
        path: &str,
    ) -> Result<impl futures::io::AsyncRead + Send + Unpin, ServiceError> {
        Ok(self
            .unidentified_push_service
            .get_from_cdn(0, path)
            .await?
            .stream)
    }

    pub async fn retrieve_groups_v2_profile_avatar(
        &mut self,
        path: &str,
    ) -> Result<impl futures::io::AsyncRead + Send + Unpin, ServiceError> {
        Ok(self
            .unidentified_push_service
            .get_from_cdn(0, path)
            .await?
            .stream)
    }
}
