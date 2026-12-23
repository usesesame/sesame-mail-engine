// SPDX-License-Identifier: AGPL-3.0-only

use super::super::VirtualQueueState;
use super::*;
use crate::queue::{ErrorDetails, HostResponse, Recipient};
use common::config::smtp::queue::QueueName;
use registry::schema::structs::{DataStore, SqliteStore};
use std::sync::Arc;
use store::backend::{ephemeral::EphemeralStore, local::LocalStore};

const NOW: u64 = 500;
const ID: u64 = 42;

fn failed() -> Message {
    let mut rcpt = Recipient::new("one@example.invalid");
    rcpt.status = temporary(Error::ConnectionError("offline".into()));
    rcpt.retry.due = 900;
    rcpt.retry.inner = 1;
    rcpt.notify.due = 800;
    rcpt.expires = QueueExpiry::Attempts(4);
    Message {
        created: 100,
        blob_hash: Default::default(),
        return_path: "sender@example.invalid".into(),
        recipients: vec![rcpt],
        received_from_ip: "127.0.0.1".parse().unwrap(),
        received_via_port: 25,
        flags: 0,
        env_id: Some("fictional".into()),
        priority: 1,
        size: 16,
        metadata: Default::default(),
        #[cfg(feature = "enterprise")]
        tenant_ids: Default::default(),
    }
}
fn temporary(details: Error) -> Status<HostResponse<Box<str>>, ErrorDetails> {
    Status::TemporaryFailure(Box::new(ErrorDetails {
        entity: "example.invalid".into(),
        details,
    }))
}

#[test]
fn status_and_expiry_matrix() {
    let mut allowed = 0;
    let mut cases = 0;
    for (state, status) in [
        failed().recipients.remove(0).status,
        Status::Scheduled,
        Status::PermanentFailure(Default::default()),
        Status::Completed(Box::new(HostResponse {
            hostname: "example.invalid".into(),
            response: smtp_proto::Response {
                code: 250,
                esc: [2, 0, 0],
                message: "ok".into(),
            },
        })),
        temporary(Error::RateLimited),
        temporary(Error::ConcurrencyLimited),
    ]
    .into_iter()
    .enumerate()
    {
        for attempt in [0, 1, 2, 3, u32::MAX] {
            for delta in [-1, 0, 1] {
                for notify in [NOW, NOW + 1] {
                    for (expiry, live) in [
                        (QueueExpiry::Attempts(3), attempt < 3),
                        (QueueExpiry::Ttl(399), false),
                        (QueueExpiry::Ttl(400), false),
                        (QueueExpiry::Ttl(401), true),
                        (QueueExpiry::Ttl(u64::MAX), false),
                    ] {
                        let mut m = failed();
                        let r = &mut m.recipients[0];
                        r.status = status.clone();
                        r.retry.inner = attempt;
                        r.retry.due = NOW.checked_add_signed(delta).unwrap();
                        r.expires = expiry;
                        r.notify.due = notify;
                        let version = ArchiveVersion::Hashed { hash: 1 };
                        let request = from_recipient(ID, version, r);
                        let ok = eligible(&m, version, request, NOW);
                        let expected = state == 0
                            && (1..=3).contains(&attempt)
                            && delta == 1
                            && notify > NOW
                            && live;
                        assert_eq!(
                            ok, expected,
                            "state={state} attempt={attempt} delta={delta} notify={notify} expires={expiry:?}"
                        );
                        allowed += usize::from(ok);
                        cases += 1;
                    }
                }
            }
        }
    }
    assert_eq!((allowed, cases), (5, 900));
}

#[test]
fn reject_ambiguous_or_unversioned_jobs() {
    let mut m = failed();
    let v = ArchiveVersion::Hashed { hash: 1 };
    let r = from_recipient(ID, v, &m.recipients[0]);
    assert!(eligible(&m, v, r, NOW));
    assert!(!eligible(
        &m,
        ArchiveVersion::Unversioned,
        Request {
            version: ArchiveVersion::Unversioned,
            ..r
        },
        NOW
    ));
    m.created = NOW + 1;
    assert!(!eligible(&m, v, r, NOW));
    m.created = 100;
    m.recipients.push(Recipient::new("held@example.invalid"));
    assert!(!eligible(&m, v, r, NOW));
    m.recipients.clear();
    assert!(!eligible(&m, v, r, NOW));
}

fn from_recipient(id: u64, version: ArchiveVersion, r: &Recipient) -> Request {
    Request {
        id,
        version,
        queue: r.queue,
        attempt: r.retry.inner,
        due: r.retry.due,
    }
}
struct Fixture {
    store: Store,
    locks: InMemoryStore,
    request: Request,
    original: Message,
    queue: VirtualQueueState,
}

impl Fixture {
    async fn new() -> Self {
        let store = if std::env::var_os("SESAME_RETRY_SQLITE").is_some() {
            let store = Store::build(DataStore::Sqlite(SqliteStore {
                path: ":memory:".into(),
                pool_workers: Some(1),
                pool_max_connections: Some(1),
            }))
            .await
            .unwrap();
            store.create_tables().await.unwrap();
            store
        } else {
            EphemeralStore::open()
        };
        let mut original = failed();
        original.created = now();
        let r = &mut original.recipients[0];
        r.retry.due += original.created;
        r.notify.due += original.created;
        let r = &original.recipients[0];
        let mut batch = BatchBuilder::new();
        batch
            .set(
                message_key(ID),
                Archiver::new(original.clone()).serialize().unwrap(),
            )
            .set(event(ID, r.queue, r.notify.due), Vec::new());
        store.write_batch(&mut batch).await.unwrap();
        let stored = read(&store, ID).await.unwrap();
        assert_eq!(stored.inner, original);
        let request = from_recipient(ID, stored.version, &original.recipients[0]);
        Self {
            store,
            locks: InMemoryStore::Local(Arc::new(LocalStore::new(100))),
            request,
            original,
            queue: VirtualQueueState::new(request.queue, 1),
        }
    }
    async fn retry(&mut self, req: Request) -> RetryResult {
        run(
            &self.store,
            &self.locks,
            std::slice::from_mut(&mut self.queue),
            false,
            false,
            1,
            req,
        )
        .await
    }
    async fn exists(&self, due: u64) -> bool {
        self.store
            .key_exists(ValueKey::from(event(ID, self.request.queue, due)))
            .await
            .unwrap()
    }
    async fn check(&self, due: Option<u64>) {
        let mut expected = self.original.clone();
        let old = expected.recipients[0].notify.due;
        if let Some(due) = due {
            assert!((expected.created..=now()).contains(&due));
            expected.recipients[0].retry.due = due;
            assert!(self.exists(due).await);
        }
        assert_eq!(self.exists(old).await, due.is_none());
        assert_eq!(read(&self.store, ID).await.unwrap().inner, expected);
    }
}

#[tokio::test]
async fn stale_and_missing_requests_do_not_write() {
    let mut q = Fixture::new().await;
    let r = q.request;
    for changed in [
        Request { id: ID + 1, ..r },
        Request {
            queue: QueueName::new("other").unwrap(),
            ..r
        },
        Request {
            version: ArchiveVersion::Unversioned,
            ..r
        },
        Request { attempt: 2, ..r },
        Request { due: 901, ..r },
    ] {
        assert_eq!(q.retry(changed).await, RetryResult::Refused);
        q.check(None).await;
    }
    let mut changed = q.original.clone();
    changed.priority += 1;
    let mut batch = BatchBuilder::new();
    batch.set(
        message_key(ID),
        Archiver::new(changed.clone()).serialize().unwrap(),
    );
    q.store.write_batch(&mut batch).await.unwrap();
    assert_eq!(q.retry(r).await, RetryResult::Refused);
    assert_eq!(read(&q.store, ID).await.unwrap().inner, changed);
}

#[tokio::test]
async fn paused_clustered_disabled_or_active_queue_refuses() {
    let mut q = Fixture::new().await;
    let r = q.request;
    for (paused, cluster) in [(true, false), (false, true)] {
        assert_eq!(
            run(
                &q.store,
                &q.locks,
                std::slice::from_mut(&mut q.queue),
                paused,
                cluster,
                1,
                r
            )
            .await,
            RetryResult::Refused
        );
    }
    q.queue.max_in_flight = 0;
    assert_eq!(q.retry(r).await, RetryResult::Refused);
    q.queue.max_in_flight = 1;
    q.queue.add_event(ID, NOW, 1, NOW);
    assert_eq!(q.retry(r).await, RetryResult::Busy);
    q.queue.tracked.get_mut(&ID).unwrap().state = super::super::TrackedState::InFlight;
    assert_eq!(q.retry(r).await, RetryResult::Busy);
    q.check(None).await;
}

#[tokio::test]
async fn busy_worker_keeps_lock_and_success_wakes_queue_once() {
    let mut q = Fixture::new().await;
    let r = q.request;
    let key = lock_id(ID, r.queue);
    assert!(
        q.locks
            .try_lock(KV_LOCK_QUEUE_MESSAGE, &key, LOCK_EXPIRY)
            .await
            .unwrap()
    );
    assert_eq!(q.retry(r).await, RetryResult::Busy);
    q.check(None).await;
    assert!(
        !q.locks
            .try_lock(KV_LOCK_QUEUE_MESSAGE, &key, LOCK_EXPIRY)
            .await
            .unwrap()
    );
    q.locks
        .remove_lock(KV_LOCK_QUEUE_MESSAGE, &key)
        .await
        .unwrap();
    assert_eq!(q.retry(r).await, RetryResult::Rescheduled);
    assert_eq!(q.queue.ready, vec![ID]);
    let due = q.queue.tracked[&ID].due;
    q.check(Some(due)).await;
    q.queue.clear_ready();
    assert_eq!(q.retry(r).await, RetryResult::Refused);
    q.check(Some(due)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_confirmation_moves_only_one_event() {
    let q = Fixture::new().await;
    let mut a = VirtualQueueState::new(q.request.queue, 1);
    let mut b = VirtualQueueState::new(q.request.queue, 1);
    let (a, b) = tokio::join!(
        run(
            &q.store,
            &q.locks,
            std::slice::from_mut(&mut a),
            false,
            false,
            1,
            q.request
        ),
        run(
            &q.store,
            &q.locks,
            std::slice::from_mut(&mut b),
            false,
            false,
            1,
            q.request
        )
    );
    let results = [a, b];
    assert_eq!(
        results
            .iter()
            .filter(|v| **v == RetryResult::Rescheduled)
            .count(),
        1
    );
    assert!(results.contains(&RetryResult::Busy) || results.contains(&RetryResult::Refused));
    let stored = read(&q.store, ID).await.unwrap();
    q.check(Some(stored.inner.recipients[0].retry.due)).await;
}

#[tokio::test]
async fn dropped_reply_keeps_one_commit_and_unlocks() {
    let mut q = Fixture::new().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    drop(rx);
    let _ = tx.send(q.retry(q.request).await);
    let due = q.queue.tracked[&ID].due;
    q.check(Some(due)).await;
    q.queue.clear_ready();
    assert_eq!(q.retry(q.request).await, RetryResult::Refused);
}

#[tokio::test]
async fn stale_revision_rolls_back_both_events() {
    let q = Fixture::new().await;
    let at = now();
    let mut staged = prepare(read(&q.store, ID).await.unwrap(), q.request, at).unwrap();
    let mut other = q.original.clone();
    other.recipients[0].status = Status::Scheduled;
    let mut batch = BatchBuilder::new();
    batch.set(
        message_key(ID),
        Archiver::new(other.clone()).serialize().unwrap(),
    );
    q.store.write_batch(&mut batch).await.unwrap();
    assert!(
        q.store
            .write_batch(&mut staged)
            .await
            .err()
            .unwrap()
            .is_assertion_failure()
    );
    assert_eq!(read(&q.store, ID).await.unwrap().inner, other);
    assert!(q.exists(other.recipients[0].notify.due).await);
    assert!(!q.exists(at).await);
}

#[tokio::test]
async fn missing_or_conflicting_event_cannot_be_overwritten() {
    let mut q = Fixture::new().await;
    let r = q.request;
    let at = now();
    let mut staged = prepare(read(&q.store, ID).await.unwrap(), r, at).unwrap();
    let mut batch = BatchBuilder::new();
    batch.set(event(ID, r.queue, at), vec![1u8]);
    q.store.write_batch(&mut batch).await.unwrap();
    assert!(
        q.store
            .write_batch(&mut staged)
            .await
            .err()
            .unwrap()
            .is_assertion_failure()
    );
    q.check(None).await;
    let mut batch = BatchBuilder::new();
    batch.clear(event(ID, r.queue, at)).clear(event(
        ID,
        r.queue,
        q.original.recipients[0].notify.due,
    ));
    q.store.write_batch(&mut batch).await.unwrap();
    assert_eq!(q.retry(r).await, RetryResult::Refused);
    assert_eq!(read(&q.store, ID).await.unwrap().inner, q.original);
}

#[tokio::test]
async fn unreadable_record_or_lock_failure_never_changes_schedule() {
    let mut q = Fixture::new().await;
    let r = q.request;
    let healthy = q.locks.clone();
    q.locks = InMemoryStore::Sql(q.store.clone());
    assert_eq!(q.retry(r).await, RetryResult::Failed);
    q.check(None).await;
    q.locks = healthy;
    let mut batch = BatchBuilder::new();
    batch.set(message_key(ID), vec![1u8, 2, 3]);
    q.store.write_batch(&mut batch).await.unwrap();
    assert_eq!(q.retry(r).await, RetryResult::Failed);
    assert!(q.exists(q.original.recipients[0].notify.due).await);
    assert!(
        q.locks
            .try_lock(KV_LOCK_QUEUE_MESSAGE, &lock_id(ID, r.queue), LOCK_EXPIRY)
            .await
            .unwrap()
    );
}

#[test]
fn rejects_an_unexpected_archive_format() {
    let m = failed();
    let v = ArchiveVersion::Versioned {
        change_id: 12,
        hash: 23,
    };
    assert!(!eligible(
        &m,
        v,
        from_recipient(ID, v, &m.recipients[0]),
        NOW
    ));
}

#[tokio::test]
async fn stored_sender_hold_is_unchanged_even_with_a_matching_snapshot() {
    let mut q = Fixture::new().await;
    let r = &mut q.original.recipients[0];
    r.status = Status::Scheduled;
    r.retry.inner = 0;
    let mut batch = BatchBuilder::new();
    batch.set(
        message_key(ID),
        Archiver::new(q.original.clone()).serialize().unwrap(),
    );
    q.store.write_batch(&mut batch).await.unwrap();
    let held = read(&q.store, ID).await.unwrap();
    let current = from_recipient(ID, held.version, &held.inner.recipients[0]);
    assert_eq!(q.retry(current).await, RetryResult::Refused);
    q.check(None).await;
}

#[tokio::test]
async fn full_ready_list_preserves_pending_scan() {
    let mut q = Fixture::new().await;
    for id in 0..q.queue.ready_capacity() {
        q.queue.add_event(id as u64, NOW, 1, NOW);
    }
    assert!(!q.queue.has_more);
    assert_eq!(q.retry(q.request).await, RetryResult::Rescheduled);
    assert!(q.queue.has_more);
    let stored = read(&q.store, ID).await.unwrap();
    q.check(Some(stored.inner.recipients[0].retry.due)).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_confirmed_session_reaches_the_guard() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };
    let mut q = Fixture::new().await;
    let (api, mut events) = tokio::sync::mpsc::channel(1);
    let (mut client, server) = UnixStream::pair().unwrap();
    let uid = client.peer_cred().unwrap().uid();
    let store = q.store.clone();
    let task = tokio::spawn(async move { local::serve(server, uid, &store, &api).await });
    let mut nonce = [0; 32];
    client.read_exact(&mut nonce).await.unwrap();
    assert!(events.try_recv().is_err());
    client.write_all(&nonce).await.unwrap();
    client.shutdown().await.unwrap();
    let Some(common::ipc::QueueEvent::RetryFailed { request, reply, .. }) = events.recv().await
    else {
        panic!()
    };
    let result = q.retry(request).await;
    assert_eq!(result, RetryResult::Rescheduled);
    reply.send(result).unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"scheduled");
    task.await.unwrap().unwrap();
    assert!(events.try_recv().is_err());
    assert!(local::candidate(&q.store).await.unwrap().is_none());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wrong_peer_and_unconfirmed_sessions_never_enqueue() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };
    let q = Fixture::new().await;
    let (api, mut events) = tokio::sync::mpsc::channel(1);
    for size in [0, 1, 32, 33, 64] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let uid = client.peer_cred().unwrap().uid();
        let store = q.store.clone();
        let tx = api.clone();
        let task = tokio::spawn(async move { local::serve(server, uid, &store, &tx).await });
        let mut nonce = [0; 32];
        client.read_exact(&mut nonce).await.unwrap();
        let mut invalid = nonce.repeat(2);
        if size == 32 {
            invalid[0] ^= 1;
        }
        client.write_all(&invalid[..size]).await.unwrap();
        client.shutdown().await.unwrap();
        let _ = task.await.unwrap();
        assert!(events.try_recv().is_err());
    }
    let (client, server) = UnixStream::pair().unwrap();
    let wrong = client.peer_cred().unwrap().uid() ^ 1;
    assert!(local::serve(server, wrong, &q.store, &api).await.is_err());
    assert!(events.try_recv().is_err());
    q.check(None).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn no_preview_when_two_deliveries_are_waiting() {
    let q = Fixture::new().await;
    assert!(local::candidate(&q.store).await.unwrap().is_some());
    let mut batch = BatchBuilder::new();
    batch.set(
        message_key(ID + 1),
        Archiver::new(q.original.clone()).serialize().unwrap(),
    );
    q.store.write_batch(&mut batch).await.unwrap();
    assert!(local::candidate(&q.store).await.unwrap().is_none());
    q.check(None).await;
}
