// SPDX-License-Identifier: AGPL-3.0-only

use super::VirtualQueueState;
use crate::queue::{
    Error, Message, Status,
    spool::{LOCK_EXPIRY, lock_id, queue_event_class as event},
};
use common::{
    KV_LOCK_QUEUE_MESSAGE,
    config::smtp::queue::QueueExpiry,
    ipc::{FailedDelivery as Request, RetryResult},
};
use store::{
    InMemoryStore, Serialize, Store, ValueKey,
    write::{
        Archive, ArchiveBytes, ArchiveVersion, Archiver, BatchBuilder, QueueClass, ValueClass,
        assert::AssertValue, now,
    },
};

#[cfg(test)]
mod tests;

pub(super) async fn run(
    store: &Store,
    locks: &InMemoryStore,
    queues: &mut [VirtualQueueState],
    paused: bool,
    clustered: bool,
    revision: u64,
    request: Request,
) -> RetryResult {
    if paused || clustered {
        return RetryResult::Refused;
    }
    if queues.iter().any(|q| q.tracked.contains_key(&request.id)) {
        return RetryResult::Busy;
    }
    let Some(queue) = queues
        .iter_mut()
        .find(|q| q.name == request.queue && q.max_in_flight > 0)
    else {
        return RetryResult::Refused;
    };
    let key = lock_id(request.id, request.queue);
    match locks
        .try_lock(KV_LOCK_QUEUE_MESSAGE, &key, LOCK_EXPIRY)
        .await
    {
        Ok(true) => {}
        Ok(false) => return RetryResult::Busy,
        Err(_) => return RetryResult::Failed,
    }
    let outcome = commit(store, request).await;
    if let Err(err) = locks.remove_lock(KV_LOCK_QUEUE_MESSAGE, &key).await {
        trc::error!(
            err.details("Failed to unlock queued delivery.")
                .caused_by(trc::location!())
        );
    }
    match outcome {
        Ok(due) => {
            queue.add_event(request.id, due, revision, now());
            RetryResult::Rescheduled
        }
        Err(result) => result,
    }
}

async fn commit(store: &Store, request: Request) -> Result<u64, RetryResult> {
    let stored = read(store, request.id).await?;
    let at = now();
    let mut batch = prepare(stored, request, at)?;
    match store.write_batch(&mut batch).await {
        Ok(_) => Ok(at),
        Err(err) if err.is_assertion_failure() => Err(RetryResult::Refused),
        Err(_) => Err(RetryResult::Failed),
    }
}

fn message_key(id: u64) -> ValueClass {
    ValueClass::Queue(QueueClass::Message(id))
}

async fn read(store: &Store, id: u64) -> Result<Archive<Message>, RetryResult> {
    let archive = store
        .get_value_fresh::<Archive<ArchiveBytes>>(ValueKey::from(message_key(id)))
        .await
        .map_err(|_| RetryResult::Failed)?
        .ok_or(RetryResult::Refused)?;
    Ok(Archive {
        version: archive.version,
        inner: archive
            .deserialize_untrusted()
            .map_err(|_| RetryResult::Failed)?,
    })
}

fn eligible(message: &Message, version: ArchiveVersion, request: Request, at: u64) -> bool {
    let [r] = message.recipients.as_slice() else {
        return false;
    };
    let Status::TemporaryFailure(failure) = &r.status else {
        return false;
    };
    if matches!(
        failure.details,
        Error::RateLimited | Error::ConcurrencyLimited
    ) || !matches!(version, ArchiveVersion::Hashed { .. })
        || message.created > at
        || matches!(r.expires, QueueExpiry::Ttl(ttl) if message.created.checked_add(ttl).is_none())
    {
        return false;
    }
    !r.is_expired(message.created, at)
        && request.version == version
        && request.queue == r.queue
        && request.attempt == r.retry.inner
        && (1..u32::MAX).contains(&request.attempt)
        && request.due == r.retry.due
        && request.due > at
        && r.notify.due > at
}

fn prepare(
    stored: Archive<Message>,
    request: Request,
    at: u64,
) -> Result<BatchBuilder, RetryResult> {
    let mut message = stored.inner;
    if !eligible(&message, stored.version, request, at) {
        return Err(RetryResult::Refused);
    }
    let old = message.next_event(None).ok_or(RetryResult::Refused)?;
    message.recipients[0].retry.due = at;
    let bytes = Archiver::new(message)
        .serialize()
        .map_err(|_| RetryResult::Failed)?;
    let mut batch = BatchBuilder::new();
    batch
        .assert_value(
            message_key(request.id),
            AssertValue::Archive(stored.version),
        )
        .assert_value(event(request.id, request.queue, old), AssertValue::Some)
        .assert_value(event(request.id, request.queue, at), AssertValue::None)
        .clear(event(request.id, request.queue, old))
        .set(event(request.id, request.queue, at), Vec::new())
        .set(message_key(request.id), bytes);
    Ok(batch)
}

#[cfg(target_os = "linux")]
pub(super) mod local {
    use super::*;
    use common::{BuildServer, Inner, ipc::QueueEvent};
    use std::{
        io::{self, ErrorKind},
        os::unix::fs::{MetadataExt, PermissionsExt},
        sync::Arc,
        time::Duration,
    };
    use store::{IterateParams, write::key::DeserializeBigEndian};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        sync::{mpsc, oneshot},
        time::timeout,
    };

    const DIRECTORY: &str = "/run/sesame-mail-retry";
    const UID: u32 = 65532;

    pub(in crate::queue::manager) async fn listen(core: Arc<Inner>) -> io::Result<()> {
        let directory = std::fs::symlink_metadata(DIRECTORY)?;
        if !directory.is_dir()
            || directory.uid() != 2000
            || directory.gid() != UID
            || directory.mode() & 0o7777 != 0o2750
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let path = std::path::Path::new(DIRECTORY).join("engine.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
        loop {
            let (socket, _) = listener.accept().await?;
            let server = core.build_server();
            if !server.core.storage.coordinator.is_enabled() {
                let _ = timeout(
                    Duration::from_secs(65),
                    serve(socket, UID, server.store(), &core.ipc.queue_tx),
                )
                .await;
            }
        }
    }

    pub(super) async fn candidate(store: &Store) -> io::Result<Option<Request>> {
        let mut ids = Vec::new();
        store
            .iterate(
                IterateParams::new(
                    ValueKey::from(message_key(0)),
                    ValueKey::from(message_key(u64::MAX)),
                )
                .no_values()
                .limit(2),
                |key, _| {
                    ids.push(key.deserialize_be_u64(0)?);
                    Ok(ids.len() < 2)
                },
            )
            .await
            .map_err(|_| ErrorKind::InvalidData)?;
        let [id] = ids.as_slice() else {
            return Ok(None);
        };
        let stored = read(store, *id).await.map_err(|_| ErrorKind::InvalidData)?;
        let [r] = stored.inner.recipients.as_slice() else {
            return Ok(None);
        };
        let request = Request {
            id: *id,
            queue: r.queue,
            version: stored.version,
            attempt: r.retry.inner,
            due: r.retry.due,
        };
        Ok(eligible(&stored.inner, stored.version, request, now()).then_some(request))
    }

    pub(super) async fn serve(
        mut socket: UnixStream,
        uid: u32,
        store: &Store,
        tx: &mpsc::Sender<QueueEvent>,
    ) -> io::Result<()> {
        if socket.peer_cred()?.uid() != uid {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let Some(request) = candidate(store).await? else {
            return socket.write_all(b"none").await;
        };
        let nonce = rand::random::<[u8; 32]>();
        socket.write_all(&nonce).await?;
        let mut input = Vec::new();
        timeout(
            Duration::from_secs(60),
            (&mut socket).take(33).read_to_end(&mut input),
        )
        .await??;
        if input.as_slice() != nonce {
            return Err(ErrorKind::InvalidData.into());
        }
        let (reply, rx) = oneshot::channel();
        if tx
            .try_send(QueueEvent::RetryFailed { request, reply })
            .is_err()
        {
            return socket.write_all(b"busy").await;
        }
        let result = timeout(Duration::from_secs(3), rx)
            .await?
            .map_err(|_| ErrorKind::BrokenPipe)?;
        socket
            .write_all(match result {
                RetryResult::Rescheduled => b"scheduled",
                RetryResult::Refused => b"refused",
                RetryResult::Busy => b"busy",
                RetryResult::Failed => b"unknown",
            })
            .await
    }
}
