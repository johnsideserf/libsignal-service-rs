//! The requests `send_message` makes, and what the receiving devices read.

use std::{
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    future::{ready, Ready},
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use async_trait::async_trait;
use futures::{future::BoxFuture, FutureExt};
use libsignal_net_grpc::proto::chat::{
    common::ServiceIdentifier,
    messages::{
        individual_recipient_message_bundle::Message as SentTo,
        send_message_authenticated_sender_response::Response as Reply,
        IndividualRecipientMessageBundle, MismatchedDevices,
        SendAuthenticatedSenderMessageRequest,
        SendMessageAuthenticatedSenderResponse, SendMessageType,
        SendSyncMessageRequest,
    },
};
use libsignal_protocol::*;
use tonic::{
    body::Body,
    codegen::{http, Service},
    server::Grpc,
    transport::{server::TcpIncoming, Server},
    Request, Response, Status,
};
use tonic_prost::ProstCodec;

use super::*;
use crate::{
    configuration::SignalServers,
    grpc::GrpcChannels,
    proto::{
        envelope, sync_message::Content as SyncContent, DataMessage,
        EditMessage, Envelope, GroupContextV2, ReceiptMessage,
    },
};

type StoreResult<T> = Result<T, SignalProtocolError>;

const TIMESTAMP: u64 = 1_700_000_000_000;

fn me() -> Aci {
    Aci::from_uuid_bytes([1; 16])
}

fn bob() -> Aci {
    Aci::from_uuid_bytes([2; 16])
}

fn device(id: u32) -> DeviceId {
    DeviceId::try_from(id).unwrap()
}

/// `InMemSignalProtocolStore` can't list or delete sessions.
#[derive(Clone)]
struct Store {
    keys: Arc<Mutex<InMemSignalProtocolStore>>,
    sessions: Arc<Mutex<BTreeMap<(String, u8), SessionRecord>>>,
}

fn key(address: &ProtocolAddress) -> (String, u8) {
    (address.name().to_owned(), address.device_id().into())
}

macro_rules! keys {
    ($self:ident.$method:ident($($arg:expr),*)) => {
        $self.keys.lock().unwrap().$method($($arg),*).now_or_never().unwrap()
    };
}

impl Store {
    fn new(identity: IdentityKeyPair, registration_id: u32) -> Self {
        let keys = InMemSignalProtocolStore::new(identity, registration_id);
        Self {
            keys: Arc::new(Mutex::new(keys.unwrap())),
            sessions: Default::default(),
        }
    }
}

#[async_trait(?Send)]
impl SessionStore for Store {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> StoreResult<Option<SessionRecord>> {
        Ok(self.sessions.lock().unwrap().get(&key(address)).cloned())
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> StoreResult<()> {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.insert(key(address), record.clone());
        Ok(())
    }
}

#[async_trait(?Send)]
impl SessionStoreExt for Store {
    async fn get_sub_device_sessions(
        &self,
        name: &ServiceId,
    ) -> StoreResult<Vec<DeviceId>> {
        let name = name.service_id_string();
        let sessions = self.sessions.lock().unwrap();
        let of_name = sessions.keys().filter(|(of, id)| *of == name && *id > 1);
        Ok(of_name.map(|(_, id)| device((*id).into())).collect())
    }

    async fn delete_session(
        &self,
        address: &ProtocolAddress,
    ) -> StoreResult<()> {
        self.sessions.lock().unwrap().remove(&key(address));
        Ok(())
    }

    async fn delete_all_sessions(&self, _: &ServiceId) -> StoreResult<usize> {
        unimplemented!()
    }
}

#[async_trait(?Send)]
impl IdentityKeyStore for Store {
    async fn get_identity_key_pair(&self) -> StoreResult<IdentityKeyPair> {
        keys!(self.get_identity_key_pair())
    }

    async fn get_local_registration_id(&self) -> StoreResult<u32> {
        keys!(self.get_local_registration_id())
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> StoreResult<IdentityChange> {
        keys!(self.save_identity(address, identity))
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> StoreResult<bool> {
        keys!(self.is_trusted_identity(address, identity, direction))
    }

    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> StoreResult<Option<IdentityKey>> {
        keys!(self.get_identity(address))
    }
}

#[async_trait(?Send)]
impl PreKeyStore for Store {
    async fn get_pre_key(&self, _: PreKeyId) -> StoreResult<PreKeyRecord> {
        unimplemented!()
    }

    async fn save_pre_key(
        &mut self,
        _: PreKeyId,
        _: &PreKeyRecord,
    ) -> StoreResult<()> {
        unimplemented!()
    }

    async fn remove_pre_key(&mut self, _: PreKeyId) -> StoreResult<()> {
        unimplemented!()
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for Store {
    async fn get_signed_pre_key(
        &self,
        id: SignedPreKeyId,
    ) -> StoreResult<SignedPreKeyRecord> {
        keys!(self.get_signed_pre_key(id))
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> StoreResult<()> {
        keys!(self.save_signed_pre_key(id, record))
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for Store {
    async fn get_kyber_pre_key(
        &self,
        id: KyberPreKeyId,
    ) -> StoreResult<KyberPreKeyRecord> {
        keys!(self.get_kyber_pre_key(id))
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> StoreResult<()> {
        keys!(self.save_kyber_pre_key(id, record))
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> StoreResult<()> {
        keys!(self.mark_kyber_pre_key_used(id, signed, base_key))
    }
}

#[async_trait(?Send)]
impl SenderKeyStore for Store {
    async fn store_sender_key(
        &mut self,
        _: &ProtocolAddress,
        _: Uuid,
        _: &SenderKeyRecord,
    ) -> StoreResult<()> {
        unimplemented!()
    }

    async fn load_sender_key(
        &mut self,
        _: &ProtocolAddress,
        _: Uuid,
    ) -> StoreResult<Option<SenderKeyRecord>> {
        unimplemented!()
    }
}

impl ProtocolStore for Store {}

/// A device that messages go to.
struct Device {
    of: Aci,
    id: u32,
    cipher: ServiceCipher<Store>,
}

impl Device {
    async fn new(
        of: Aci,
        id: u32,
        identity: IdentityKeyPair,
    ) -> (Self, PreKeyBundle) {
        let mut rng = rng();
        let registration_id = 100 + id;
        let mut store = Store::new(identity, registration_id);
        let pair = KeyPair::generate(&mut rng);
        let signature = identity
            .private_key()
            .calculate_signature(&pair.public_key.serialize(), &mut rng)
            .unwrap();
        let time = Timestamp::from_epoch_millis(1);
        let signed = SignedPreKeyRecord::new(1.into(), time, &pair, &signature);
        let kyber = KyberPreKeyRecord::generate(
            kem::KeyType::Kyber1024,
            1.into(),
            identity.private_key(),
        )
        .unwrap();
        store.save_signed_pre_key(1.into(), &signed).await.unwrap();
        store.save_kyber_pre_key(1.into(), &kyber).await.unwrap();
        let bundle = PreKeyBundle::new(
            registration_id,
            device(id),
            None,
            1.into(),
            pair.public_key,
            signature.to_vec(),
            1.into(),
            kyber.public_key().unwrap(),
            kyber.signature().unwrap(),
            *identity.identity_key(),
        )
        .unwrap();
        let address = of.to_protocol_address(device(id)).unwrap();
        let cipher = ServiceCipher::new(store, vec![], address);
        (Self { of, id, cipher }, bundle)
    }

    /// What this device reads in a request.
    async fn read(&mut self, request: &Sent) -> ContentBody {
        let message = &request.messages[&self.id];
        let kind = match message.r#type() {
            SendMessageType::PrekeyMessage => envelope::Type::PrekeyMessage,
            SendMessageType::DoubleRatchet => envelope::Type::DoubleRatchet,
            other => panic!("{other:?}"),
        };
        let envelope = Envelope {
            r#type: Some(kind.into()),
            source_service_id: Some(me().service_id_string()),
            source_device_id: Some(2),
            destination_service_id: Some(self.of.service_id_string()),
            client_timestamp: Some(TIMESTAMP),
            content: Some(message.payload.clone()),
            ..Default::default()
        };
        let opened = self.cipher.open_envelope(envelope, &mut rng()).await;
        opened.unwrap().expect("a content").body
    }
}

#[derive(Debug)]
struct Sent {
    /// None: to our own other devices.
    to: Option<ServiceIdentifier>,
    messages: BTreeMap<u32, SentTo>,
}

#[derive(Default)]
struct Requests {
    sent: Vec<Sent>,
    /// The next answers; then everything works.
    answers: VecDeque<Result<Reply, Status>>,
}

impl Requests {
    fn take(
        &mut self,
        to: Option<ServiceIdentifier>,
        bundle: Option<IndividualRecipientMessageBundle>,
    ) -> Result<Reply, Status> {
        let bundle = bundle.unwrap();
        assert_eq!(bundle.timestamp, TIMESTAMP);
        let messages = bundle.messages.into_iter().collect();
        self.sent.push(Sent { to, messages });
        self.answers.pop_front().unwrap_or(Ok(Reply::Success(())))
    }
}

/// A server that takes messages.
#[derive(Clone, Default)]
struct FakeServer(Arc<Mutex<Requests>>);

struct Answer<F>(F);

impl<Q, F> Service<Request<Q>> for Answer<F>
where
    F: FnMut(Q) -> Result<Reply, Status>,
{
    type Response = Response<SendMessageAuthenticatedSenderResponse>;
    type Error = Status;
    type Future = Ready<Result<Self::Response, Status>>;

    fn poll_ready(&mut self, _: &mut Context) -> Poll<Result<(), Status>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Q>) -> Self::Future {
        let reply = (self.0)(request.into_inner());
        ready(reply.map(|reply| {
            Response::new(SendMessageAuthenticatedSenderResponse {
                response: Some(reply),
            })
        }))
    }
}

impl Service<http::Request<Body>> for FakeServer {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let requests = self.0.clone();
        Box::pin(async move {
            let path = request.uri().path().to_owned();
            let take =
                move |to, messages| requests.lock().unwrap().take(to, messages);
            Ok(match path.as_str() {
                "/org.signal.chat.messages.Messages/SendMessage" => {
                    let answer =
                        Answer(|r: SendAuthenticatedSenderMessageRequest| {
                            take(r.destination, r.messages)
                        });
                    let codec = ProstCodec::default();
                    Grpc::new(codec).unary(answer, request).await
                },
                "/org.signal.chat.messages.Messages/SendSyncMessage" => {
                    let answer = Answer(|r: SendSyncMessageRequest| {
                        take(None, r.messages)
                    });
                    let codec = ProstCodec::default();
                    Grpc::new(codec).unary(answer, request).await
                },
                // Also sealed messages: no test expects one.
                _ => Status::unimplemented(path).into_http(),
            })
        })
    }
}

fn sender(
    server: &FakeServer,
    store: Store,
    identity: IdentityKeyPair,
    id: u32,
) -> MessageSender<Store> {
    let incoming = TcpIncoming::bind(([127, 0, 0, 1], 0).into()).unwrap();
    let url = format!("http://{}", incoming.local_addr().unwrap());
    let serve = Server::builder().serve_with_incoming(server.clone(), incoming);
    tokio::spawn(serve);

    let grpc = GrpcChannels::plain(url);
    let address = me().to_protocol_address(device(id)).unwrap();
    MessageSender::new(
        SignalWebSocket::unconnected().0.with_grpc(grpc.clone()),
        SignalWebSocket::unconnected().0.with_grpc(grpc),
        PushService::new(SignalServers::Staging, None, "test"),
        ServiceCipher::new(store.clone(), vec![], address),
        store,
        me(),
        Pni::from_uuid_bytes([3; 16]),
        identity,
        None,
        device(id),
    )
}

/// Us on device 2, with a phone, a tablet (device 3) and Bob's phone.
struct Setup {
    sender: MessageSender<Store>,
    server: FakeServer,
    phone: Device,
    tablet: Device,
    bob: Device,
}

async fn setup() -> Setup {
    let ours = IdentityKeyPair::generate(&mut rng());
    let theirs = IdentityKeyPair::generate(&mut rng());
    let server = FakeServer::default();
    let mut sender = sender(&server, Store::new(ours, 102), ours, 2);
    let (phone, phone_keys) = Device::new(me(), 1, ours).await;
    let (tablet, tablet_keys) = Device::new(me(), 3, ours).await;
    let (bob, bob_keys) = Device::new(bob(), 1, theirs).await;
    for (to, keys) in [
        (&phone, phone_keys),
        (&tablet, tablet_keys),
        (&bob, bob_keys),
    ] {
        let address = to.of.to_protocol_address(device(to.id)).unwrap();
        sender.cipher.start_session(&address, &keys).await.unwrap();
    }
    Setup {
        sender,
        server,
        phone,
        tablet,
        bob,
    }
}

impl Setup {
    fn answer(&self, answers: impl IntoIterator<Item = Result<Reply, Status>>) {
        self.server.0.lock().unwrap().answers.extend(answers);
    }

    async fn send(
        &mut self,
        to: Aci,
        message: impl Into<ContentBody>,
    ) -> SendMessageResult {
        // Callers may have one for our own account too.
        let access = (to == me()).then(access);
        self.sender
            .send_message(
                &to.into(),
                access.as_ref(),
                message,
                TIMESTAMP,
                false,
                false,
            )
            .await
    }

    /// The requests so far: to whom, and to which devices.
    fn requests(&self) -> Vec<(Option<Aci>, Vec<u32>)> {
        let about = |sent: &Sent| {
            let to = sent.to.as_ref().map(|to| {
                Aci::from_uuid_bytes(to.uuid.clone().try_into().unwrap())
            });
            (to, sent.messages.keys().copied().collect())
        };
        let requests = self.server.0.lock().unwrap();
        requests.sent.iter().map(about).collect()
    }

    fn take_sent(&self) -> Vec<Sent> {
        std::mem::take(&mut self.server.0.lock().unwrap().sent)
    }
}

fn access() -> UnidentifiedAccess {
    let mut rng = rng();
    let root = KeyPair::generate(&mut rng);
    let signer = KeyPair::generate(&mut rng);
    let server = ServerCertificate::new(
        1,
        signer.public_key,
        &root.private_key,
        &mut rng,
    );
    let certificate = SenderCertificate::new(
        me().service_id_string(),
        None,
        signer.public_key,
        device(2),
        Timestamp::from_epoch_millis(TIMESTAMP),
        server.unwrap(),
        &signer.private_key,
        &mut rng,
    );
    UnidentifiedAccess {
        key: vec![0; 16],
        certificate: certificate.unwrap(),
    }
}

fn read_notice() -> SyncMessage {
    SyncMessage {
        read: vec![sync_message::Read {
            sender_aci_binary: Some(bob().service_id_binary()),
            timestamp: Some(5),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn text(body: &str) -> DataMessage {
    DataMessage {
        body: Some(body.into()),
        timestamp: Some(TIMESTAMP),
        ..Default::default()
    }
}

fn transcript(body: ContentBody) -> sync_message::Sent {
    match body {
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::Sent(sent)),
            ..
        }) => sent,
        other => panic!("{other:?}"),
    }
}

fn offline() -> Result<Reply, Status> {
    Err(Status::unavailable("offline"))
}

#[tokio::test]
async fn a_sync_message_is_sent_once() {
    let mut setup = setup().await;
    let sent = setup.send(me(), read_notice()).await.unwrap();
    assert_eq!(setup.requests(), [(None, vec![1, 3])]);
    assert_eq!((sent.recipient, sent.unidentified), (me().into(), false));

    let requests = setup.take_sent();
    for device in [&mut setup.phone, &mut setup.tablet] {
        let ContentBody::SynchronizeMessage(read) =
            device.read(&requests[0]).await
        else {
            panic!("not a sync message")
        };
        assert_eq!(read, read_notice());
    }
}

/// The server delivers nothing of a request that it refuses.
#[tokio::test]
async fn a_sync_message_is_sent_once_after_a_device_mismatch() {
    let mut setup = setup().await;
    setup.answer([Ok(Reply::MismatchedDevices(MismatchedDevices {
        extra_devices: vec![3],
        ..Default::default()
    }))]);
    setup.send(me(), read_notice()).await.unwrap();
    assert_eq!(setup.requests(), [(None, vec![1, 3]), (None, vec![1])]);
}

#[tokio::test]
async fn a_sync_message_that_fails_is_an_error_and_not_sent_again() {
    let mut setup = setup().await;
    setup.answer([offline()]);
    let error = setup.send(me(), read_notice()).await.unwrap_err();
    assert!(error.to_string().contains("offline"), "{error}");
    assert_eq!(setup.requests().len(), 1);
}

/// What we read or accept is not for the contact to know.
#[tokio::test]
async fn a_sync_message_about_a_contact_goes_only_to_our_devices() {
    let mut setup = setup().await;
    setup.send(bob(), read_notice()).await.unwrap();
    assert_eq!(setup.requests(), [(None, vec![1, 3])]);

    setup.answer([offline()]);
    setup.send(bob(), read_notice()).await.unwrap_err();
    assert_eq!(setup.requests().len(), 2);
}

#[tokio::test]
async fn a_sync_message_without_other_devices_is_not_sent() {
    let server = FakeServer::default();
    let identity = IdentityKeyPair::generate(&mut rng());
    let mut sender = sender(&server, Store::new(identity, 101), identity, 1);
    let to = me().into();
    let result = sender
        .send_message(&to, None, read_notice(), TIMESTAMP, false, false)
        .await;
    assert!(
        matches!(result, Err(MessageSenderError::NoMessagesToSend)),
        "{result:?}"
    );
    assert!(server.0.lock().unwrap().sent.is_empty());
}

#[tokio::test]
async fn a_message_to_a_contact_has_one_transcript() {
    let mut setup = setup().await;
    let sent = setup.send(bob(), text("hi")).await.unwrap();
    assert_eq!(sent.recipient, ServiceId::from(bob()));
    let edit = EditMessage {
        target_sent_timestamp: Some(TIMESTAMP),
        data_message: Some(text("hello")),
    };
    setup.send(bob(), edit.clone()).await.unwrap();
    let to_bob = (Some(bob()), vec![1]);
    let to_us = (None, vec![1, 3]);
    let expected = [to_bob.clone(), to_us.clone(), to_bob, to_us];
    assert_eq!(setup.requests(), expected);

    let requests = setup.take_sent();
    let ContentBody::DataMessage(got) = setup.bob.read(&requests[0]).await
    else {
        panic!("not a message")
    };
    assert_eq!(got, text("hi"));
    let copy = transcript(setup.phone.read(&requests[1]).await);
    assert_eq!(copy.message, Some(text("hi")));
    assert_eq!(copy.parse_destination_service_id(), Some(bob().into()));
    assert_eq!(copy.unidentified_status.len(), 1);
    let copy = transcript(setup.phone.read(&requests[3]).await);
    assert_eq!((copy.message, copy.edit_message), (None, Some(edit)));
}

#[tokio::test]
async fn a_receipt_has_no_transcript() {
    let mut setup = setup().await;
    setup.send(bob(), ReceiptMessage::default()).await.unwrap();
    assert_eq!(setup.requests(), [(Some(bob()), vec![1])]);
}

/// The contact has the message, and would get a second one from a resend.
#[tokio::test]
async fn a_failed_transcript_does_not_fail_the_message() {
    let mut setup = setup().await;
    setup.answer([Ok(Reply::Success(())), offline()]);
    setup.send(bob(), text("hi")).await.unwrap();
    assert_eq!(setup.requests().len(), 2);
}

#[tokio::test]
async fn a_note_to_self_is_sent_once_as_a_transcript() {
    let mut setup = setup().await;
    setup.send(me(), text("milk")).await.unwrap();
    assert_eq!(setup.requests(), [(None, vec![1, 3])]);
    let requests = setup.take_sent();
    let copy = transcript(setup.phone.read(&requests[0]).await);
    assert_eq!(copy.message, Some(text("milk")));
    assert_eq!(copy.parse_destination_service_id(), Some(me().into()));

    setup.answer([offline()]);
    setup.send(me(), text("milk")).await.unwrap_err();
    assert_eq!(setup.requests().len(), 1);
}

#[tokio::test]
async fn a_group_of_our_own_still_has_one_transcript() {
    let mut setup = setup().await;
    let update = DataMessage {
        group_v2: Some(GroupContextV2 {
            master_key: Some(vec![7; 32]),
            revision: Some(0),
            group_change: None,
        }),
        timestamp: Some(TIMESTAMP),
        ..Default::default()
    };
    for (answer, arrived) in
        [(Ok(Reply::Success(())), true), (offline(), false)]
    {
        setup.answer([answer]);
        let (members, devices) = setup
            .sender
            .send_message_to_group_and_devices(
                [],
                update.clone(),
                TIMESTAMP,
                false,
            )
            .await;
        assert!(members.is_empty());
        assert_eq!(devices.is_ok(), arrived);
        let requests = setup.take_sent();
        assert_eq!(requests.len(), 1);
        if arrived {
            let copy = transcript(setup.phone.read(&requests[0]).await);
            assert_eq!(copy.message.as_ref(), Some(&update));
            assert_eq!(copy.destination_service_id, None);
        }
    }
}

#[tokio::test]
async fn a_group_message_that_our_devices_miss_still_reaches_the_members() {
    let mut setup = setup().await;
    setup.answer([Ok(Reply::Success(())), offline()]);
    let (members, devices) = setup
        .sender
        .send_message_to_group_and_devices(
            [(bob().into(), None, false)],
            text("hi"),
            TIMESTAMP,
            false,
        )
        .await;
    assert!(members.iter().all(Result::is_ok));
    assert_eq!(members.len(), 1);
    assert!(devices.is_err());
}
