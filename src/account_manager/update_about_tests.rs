//! Changing the about text and emoji against a server that does what
//! Signal-Server's `ProfileController` does.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use futures::StreamExt;
use rand::Rng;
use serde_json::{json, Value};
use zkgroup::ServerSecretParams;

use super::*;
use crate::configuration::SignalServers;
use crate::proto::WebSocketResponseMessage;

const ENCRYPTED: [&str; 5] = [
    "name",
    "about",
    "aboutEmoji",
    "paymentAddress",
    "phoneNumberSharing",
];

/// How the server answers a request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    Works,
    Status(u32),
    Never,
}

struct Server {
    secret: ServerSecretParams,
    aci: Aci,
    /// Ours.
    key: ProfileKey,
    /// The one of the account's latest write.
    current_key: ProfileKey,
    profile: Value,
    /// Id, and whether it is visible.
    badges: Vec<(&'static str, bool)>,
    read: Answer,
    write: Answer,
    verbs: Vec<String>,
    written: Vec<Value>,
}

fn encode(bytes: impl AsRef<[u8]>) -> Value {
    BASE64_RELAXED.encode(bytes).into()
}

fn decode(value: &Value) -> Vec<u8> {
    BASE64_RELAXED.decode(value.as_str().unwrap()).unwrap()
}

fn version(key: &ProfileKey, aci: Aci) -> String {
    let version = bincode::serialize(&key.get_profile_key_version(aci));
    String::from_utf8(version.unwrap()).unwrap()
}

impl Server {
    /// A full profile, with an emoji and an about text.
    fn new() -> Self {
        let mut rng = rand::rng();
        let key = ProfileKey::generate(rng.random());
        let cipher = ProfileCipher::new(key);
        let name = ProfileName {
            given_name: "Ann",
            family_name: Some("Example"),
        };
        let about = cipher.encrypt_about("Hello".into(), &mut rng);
        let emoji = cipher.encrypt_emoji("🐠".into(), &mut rng);
        Self {
            secret: ServerSecretParams::generate(rng.random()),
            aci: Aci::from_uuid_bytes([7; 16]),
            key,
            current_key: key,
            profile: json!({
                "name": encode(cipher.encrypt_name(name, &mut rng).unwrap()),
                "about": encode(about.unwrap()),
                "aboutEmoji": encode(emoji.unwrap()),
                // As long as the real ones. Nothing here looks inside.
                "paymentAddress": encode([3; 582]),
                "phoneNumberSharing": encode([4; 29]),
                "avatar": "profiles/avatar",
            }),
            badges: vec![("BOOST", true), ("STAR", true), ("GIFT", false)],
            read: Answer::Works,
            write: Answer::Works,
            verbs: vec![],
            written: vec![],
        }
    }

    fn get(&self, path: &str) -> Value {
        let path = path.strip_prefix("/v1/profile/").unwrap();
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let parts: Vec<_> = path.split('/').collect();
        assert_eq!(parts[0], self.aci.service_id_string());
        assert_eq!(parts[1], version(&self.key, self.aci));
        let is_current = parts[1] == version(&self.current_key, self.aci);

        let mut answer = self.profile.clone();
        answer["capabilities"] = json!({});
        let badge = |(id, visible): &(&str, bool)| json!({"id": id, "visible": visible});
        answer["badges"] = self.badges.iter().map(badge).collect();
        if !is_current {
            answer["paymentAddress"] = Value::Null;
        }
        if let Some(request) = parts.get(2) {
            assert_eq!(query, "credentialType=expiringProfileKey");
            let request = hex::decode(request).unwrap();
            let request = zkgroup::deserialize(&request).unwrap();
            let days = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let days = days.as_secs() / 86400 + 7;
            let credential = self.secret.issue_expiring_profile_key_credential(
                rand::rng().random(),
                &request,
                self.aci,
                self.key.get_commitment(self.aci),
                zkgroup::Timestamp::from_epoch_seconds(days * 86400),
            );
            answer["credential"] = match is_current {
                true => encode(zkgroup::serialize(&credential.unwrap())),
                false => Value::Null,
            };
        }
        answer
    }

    fn put(&mut self, body: Value) {
        assert_eq!(body["version"], version(&self.key, self.aci));
        let commitment = self.key.get_commitment(self.aci);
        let commitment = bincode::serialize(&commitment).unwrap();
        assert_eq!(decode(&body["commitment"]), commitment);
        for (field, sizes) in ENCRYPTED.into_iter().zip([
            &[81, 285][..],
            &[0, 156, 282, 540],
            &[0, 60],
            &[0, 582],
            &[0, 29],
        ]) {
            let value = body.get(field).unwrap_or(&Value::Null);
            let size = value.as_str().map_or(0, |_| decode(value).len());
            assert!(sizes.contains(&size), "{field}: {size}");
            self.profile[field] = value.clone();
        }
        if body["avatar"] != true {
            self.profile["avatar"] = Value::Null;
        } else if body["sameAvatar"] != true {
            self.profile["avatar"] = "profiles/new".into();
        }
        if let Some(ids) = body["badgeIds"].as_array() {
            for (id, visible) in &mut self.badges {
                *visible = ids.contains(&json!(id));
            }
        }
        self.current_key = self.key;
        self.written.push(body);
    }

    async fn update(
        &mut self,
        about: Option<&str>,
        emoji: Option<&str>,
    ) -> Result<(), String> {
        let (websocket, mut requests) = SignalWebSocket::unconnected();
        let service = PushService::new(SignalServers::Staging, None, "test");
        let mut manager =
            AccountManager::new(service, websocket, Some(self.key));
        let (aci, params) = (self.aci, self.secret.get_public_params());
        let (about, emoji) = (about.map(Into::into), emoji.map(Into::into));
        let mut rng = rand::rng();
        let update = manager.update_about(aci, about, emoji, &params, &mut rng);
        let serve = async {
            while let Some((request, answer)) = requests.next().await {
                self.verbs.push(request.verb().to_string());
                let is_read = request.verb() == "GET";
                let how = if is_read { self.read } else { self.write };
                let (status, body) = match how {
                    Answer::Never => return,
                    Answer::Status(status) => (status, vec![]),
                    Answer::Works if is_read => {
                        let body = self.get(request.path());
                        (200, serde_json::to_vec(&body).unwrap())
                    },
                    Answer::Works => {
                        let body = serde_json::from_slice(request.body());
                        self.put(body.unwrap());
                        (200, vec![])
                    },
                };
                let response = WebSocketResponseMessage {
                    status: Some(status),
                    body: Some(body),
                    ..Default::default()
                };
                answer.send(Ok(response)).unwrap();
            }
            std::future::pending::<()>().await
        };
        // Whoever waits too long gives up, which drops the update.
        tokio::select! {
            result = update => result.map_err(|e| e.to_string()),
            () = serve => Err("no answer".to_string()),
        }
    }

    fn about(&self) -> String {
        let cipher = ProfileCipher::new(self.key);
        cipher
            .decrypt_about(decode(&self.profile["about"]))
            .unwrap()
    }

    fn emoji(&self) -> String {
        let cipher = ProfileCipher::new(self.key);
        let emoji = decode(&self.profile["aboutEmoji"]);
        cipher.decrypt_emoji(emoji).unwrap()
    }
}

/// What the server has apart from the `changed` fields.
fn kept(
    server: &Server,
    changed: &[&str],
) -> (Value, Vec<(&'static str, bool)>) {
    let mut profile = server.profile.clone();
    for field in changed {
        profile.as_object_mut().unwrap().remove(*field);
    }
    (profile, server.badges.clone())
}

#[tokio::test]
async fn a_new_about_text_keeps_everything_else() {
    let mut server = Server::new();
    let before = server.profile.clone();
    let others = kept(&server, &["about"]);
    server.update(Some("Bye"), None).await.unwrap();
    assert_eq!(server.about(), "Bye");
    // Also the bytes: nothing was encrypted anew.
    assert_eq!(kept(&server, &["about"]), others);

    let [sent] = &server.written[..] else {
        panic!("{:?}", server.written)
    };
    for field in ["name", "aboutEmoji", "paymentAddress", "phoneNumberSharing"]
    {
        assert_eq!(sent[field], before[field], "{field}");
    }
    assert_eq!(
        (&sent["avatar"], &sent["sameAvatar"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(server.verbs, ["GET", "PUT"]);
}

/// The server hides all badges on `[]` and keeps them if there is no list.
#[tokio::test]
async fn the_badges_are_not_mentioned() {
    let mut server = Server::new();
    server.update(Some("Bye"), None).await.unwrap();
    let sent = server.written[0].as_object().unwrap();
    assert!(!sent.contains_key("badgeIds"), "{sent:?}");
    let mut fields: Vec<_> = sent.keys().map(String::as_str).collect();
    fields.sort_unstable();
    let expected = [
        "about",
        "aboutEmoji",
        "avatar",
        "commitment",
        "name",
        "paymentAddress",
        "phoneNumberSharing",
        "sameAvatar",
        "version",
    ];
    assert_eq!(fields, expected);
}

#[tokio::test]
async fn a_new_emoji_keeps_everything_else() {
    let mut server = Server::new();
    let others = kept(&server, &["aboutEmoji"]);
    server.update(None, Some("🎸")).await.unwrap();
    assert_eq!(server.emoji(), "🎸");
    assert_eq!(kept(&server, &["aboutEmoji"]), others);
}

#[tokio::test]
async fn both_can_change_at_once() {
    let mut server = Server::new();
    let others = kept(&server, &["about", "aboutEmoji"]);
    server.update(Some("Bye"), Some("🎸")).await.unwrap();
    assert_eq!(
        (server.about(), server.emoji()),
        ("Bye".into(), "🎸".into())
    );
    assert_eq!(kept(&server, &["about", "aboutEmoji"]), others);
    assert_eq!(server.written.len(), 1);
}

/// As Signal-Android does it: encrypted, so the server can't see that it is
/// empty.
#[tokio::test]
async fn an_empty_text_clears_the_field() {
    let mut server = Server::new();
    server.update(Some(""), None).await.unwrap();
    assert_eq!(
        (server.about(), server.emoji()),
        (String::new(), "🐠".into())
    );
    assert_eq!(decode(&server.written[0]["about"]).len(), 156);
    server.update(None, Some("")).await.unwrap();
    assert_eq!(
        (server.about(), server.emoji()),
        (String::new(), String::new())
    );
}

#[tokio::test]
async fn fields_that_are_not_set_stay_so() {
    let mut server = Server::new();
    for field in ["aboutEmoji", "paymentAddress", "phoneNumberSharing"] {
        server.profile[field] = Value::Null;
    }
    server.profile["avatar"] = Value::Null;
    let others = kept(&server, &["about"]);
    server.update(Some("Bye"), None).await.unwrap();
    assert_eq!(kept(&server, &["about"]), others);
}

#[tokio::test]
async fn the_longest_texts_fit_and_longer_ones_are_refused() {
    let mut server = Server::new();
    for length in [128, 129, 254, 255, 512] {
        let about = "a".repeat(length);
        server.update(Some(&about), None).await.unwrap();
        assert_eq!(server.about(), about);
    }
    server.update(None, Some(&"e".repeat(32))).await.unwrap();
    assert_eq!(server.emoji().len(), 32);

    server.verbs.clear();
    let about = "ä".repeat(257);
    server.update(Some(&about), None).await.unwrap_err();
    server
        .update(None, Some(&"e".repeat(33)))
        .await
        .unwrap_err();
    assert!(server.verbs.is_empty(), "{:?}", server.verbs);
}

/// The payment address is hidden then, and a write would make the old
/// profile the current one.
#[tokio::test]
async fn nothing_is_written_under_an_old_profile_key() {
    let mut server = Server::new();
    server.current_key = ProfileKey::generate([9; 32]);
    let before = server.profile.clone();
    let error = server.update(Some("Bye"), None).await.unwrap_err();
    assert!(error.contains("isn't the current one"), "{error}");
    assert_eq!((server.verbs.len(), &server.profile), (1, &before));
}

#[tokio::test]
async fn nothing_is_written_without_a_readable_name() {
    let mut rng = rand::rng();
    let mut encrypt = |key, given_name| {
        let family_name = None;
        let name = ProfileName {
            given_name,
            family_name,
        };
        encode(
            ProfileCipher::new(key)
                .encrypt_name(name, &mut rng)
                .unwrap(),
        )
    };
    let mut server = Server::new();
    for name in [
        Value::Null,
        "".into(),
        encode([1; 5]),
        encode([1; 81]),
        encrypt(ProfileKey::generate([9; 32]), "Ann"),
        encrypt(server.key, ""),
    ] {
        server.profile["name"] = name.clone();
        let error = server.update(Some("Bye"), None).await.unwrap_err();
        assert!(error.contains("name can't be read"), "{name}: {error}");
        assert!(server.written.is_empty(), "{name}");
    }
}

#[tokio::test]
async fn nothing_is_written_after_a_failed_read() {
    for read in [
        Answer::Status(401),
        Answer::Status(404),
        Answer::Status(429),
        Answer::Status(500),
        Answer::Never,
    ] {
        let mut server = Server::new();
        server.read = read;
        server.update(Some("Bye"), None).await.unwrap_err();
        assert_eq!(server.verbs, ["GET"], "{read:?}");
    }
}

#[tokio::test]
async fn a_failed_write_is_an_error_and_not_tried_again() {
    for (write, why) in [
        (Answer::Status(403), "payment address not allowed"),
        (Answer::Status(401), "Authorization failed"),
        (Answer::Status(422), "422"),
        (Answer::Status(500), "500"),
        (Answer::Never, "no answer"),
    ] {
        let mut server = Server::new();
        server.write = write;
        let error = server.update(Some("Bye"), None).await.unwrap_err();
        assert!(error.contains(why), "{write:?}: {error}");
        assert_eq!(server.verbs, ["GET", "PUT"], "{write:?}");
    }
}
