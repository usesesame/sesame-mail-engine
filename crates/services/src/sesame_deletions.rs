/*
 * SPDX-FileCopyrightText: 2026 Sesame Contributors
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

mod plan;

use crate::task_manager::{
    outcome::Outcome,
    tasks::{destroy_account::DestroyAccountTask, rebuild_shares::RevokeAccountGrants},
};
use common::{BuildServer, Inner, Server, cache::invalidate::CacheInvalidationBuilder};
use directory::{
    Directory,
    backend::sesame::{SesameDirectory, deletions::MailDeletion},
};
use email::submission::DeliveryResults;
use plan::{
    DAY, HOLD_FILE, Mailbox, Moment, Notice, Owner, Queued, Recorded, Removal, Step, is_held,
    is_queued_by, message_owner, next_step, read_queued,
};
use registry::{
    schema::{
        prelude::{Object, ObjectInner, ObjectType, Property},
        structs::{Account, TaskDestroyAccount, UserAccount, UserRoles},
    },
    types::{id::ObjectId, map::Map},
};
use smtp::queue::{MessageWrapper, QueueId, spool::SmtpSpool};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use store::{
    Deserialize, IterateParams, Subspace, U32_LEN, ValueKey,
    ahash::AHashSet,
    registry::{
        RegistryQuery,
        write::{RegistryWrite, RegistryWriteResult},
    },
    write::{
        AnyClass, Archive, ArchiveBytes, BatchBuilder, QueueClass, ValueClass,
        key::{DeserializeBigEndian, KeySerializer},
        now,
    },
};
use trc::{AddContext, StoreEvent, TaskManagerEvent};
use types::id::Id;

const POLL: Duration = Duration::from_secs(30);
const PURGE_PAUSE: Duration = Duration::from_secs(60 * 60);
const RECORD_KIND: u8 = b'S';
const NO_ANSWER: &str =
    "The account server has no mail deletion route. Update it or check the proxy in front of it";

const LINKED_ACCOUNT_TYPES: &[ObjectType] = &[
    ObjectType::PublicKey,
    ObjectType::MaskedEmail,
    ObjectType::OAuthGrant,
];

#[derive(Default)]
struct Worker {
    purged_at: Option<Instant>,
    counted_at: Option<Instant>,
    unreported: AHashSet<String>,
    purged: AHashSet<String>,
    unanswered: Notice,
    unreadable: Notice,
    withheld: Notice,
    refused: Notice,
    unfinished: Notice,
    unreadable_messages: Notice,
}

enum Progress {
    Waiting,
    Refused,
    Settled { is_clear: bool },
}

#[derive(Default)]
struct Queue {
    left: usize,
    unreadable: Vec<QueueId>,
}

struct Person {
    object: Object,
    user: UserAccount,
}

pub fn spawn_mail_deletions(inner: Arc<Inner>) {
    tokio::spawn(async move {
        let mut worker = Worker::default();
        loop {
            let server = inner.build_server();
            if server.core.network.roles.task_scheduler
                && let Some(directory) = server.get_default_directory().cloned()
                && let Directory::Sesame(directory) = directory.as_ref()
            {
                match worker.run(&server, directory).await {
                    Ok(true) if is_due(worker.counted_at, DAY) => {
                        worker.counted_at = Some(Instant::now());
                        if let Err(err) = count_leftovers(&server, directory).await {
                            trc::error!(err.details("Leftover mailboxes could not be counted"));
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        trc::error!(err.details("Mail deletions could not be worked through"));
                    }
                }
            }
            tokio::time::sleep(POLL).await;
        }
    });
}

fn is_due(last: Option<Instant>, pause: Duration) -> bool {
    last.is_none_or(|last| last.elapsed() >= pause)
}

fn failed(details: &'static str) -> trc::Error {
    StoreEvent::UnexpectedError.into_err().details(details)
}

fn tell(notice: &mut Notice, count: u64, details: &'static str) {
    if notice.is_due(count, Instant::now()) {
        trc::event!(
            TaskManager(TaskManagerEvent::TaskFailed),
            Details = details,
            Total = count,
        );
    }
}

impl Worker {
    async fn run(&mut self, server: &Server, directory: &SesameDirectory) -> trc::Result<bool> {
        let Some(deletions) = directory.mail_deletions().await? else {
            tell(&mut self.unanswered, 1, NO_ANSWER);
            return Ok(false);
        };
        tell(&mut self.unanswered, 0, NO_ANSWER);
        tell(
            &mut self.unreadable,
            deletions.unreadable,
            "Mail deletions from the account server could not be read",
        );
        tell(
            &mut self.withheld,
            deletions.withheld,
            "Mail deletions name an address that is in use again",
        );
        let hold = Path::new(HOLD_FILE);
        let mut held = false;
        let mut refused = 0;
        let mut unfinished = 0;
        let mut unreadable = AHashSet::new();
        let mut settled = Vec::new();
        for deletion in &deletions.list {
            if self.unreported.contains(&deletion.id) {
                self.report(directory, deletion).await;
                continue;
            }
            held = held || is_held(hold).await;
            if held {
                continue;
            }
            match advance(server, directory, deletion, &mut unreadable).await {
                Ok(Progress::Waiting) => {}
                Ok(Progress::Refused) => refused += 1,
                Ok(Progress::Settled { is_clear }) => {
                    unfinished += u64::from(!is_clear);
                    settled.push((deletion, is_clear));
                }
                Err(err) => {
                    trc::error!(err.details("A mail deletion will be tried again"));
                }
            }
        }
        if held {
            refused = self.refused.count();
            unfinished = self.unfinished.count();
        } else if self
            .unreadable_messages
            .is_due(unreadable.len() as u64, Instant::now())
        {
            for queue_id in unreadable {
                trc::event!(
                    TaskManager(TaskManagerEvent::TaskFailed),
                    QueueId = queue_id,
                    Details = "A queued message could not be read, so mail deletions wait for it",
                );
            }
        }
        tell(
            &mut self.refused,
            refused,
            "Mail deletions name a mailbox that is not the deleted one",
        );
        tell(
            &mut self.unfinished,
            unfinished,
            "Mail deletions wait for queued messages",
        );
        let needs_purge = settled
            .iter()
            .any(|(deletion, is_clear)| *is_clear || !self.purged.contains(&deletion.id));
        if !needs_purge || !is_due(self.purged_at, PURGE_PAUSE) || is_held(hold).await {
            return Ok(true);
        }
        self.purged_at = Some(Instant::now());
        server
            .store()
            .purge_blobs_all_shards(server.blob_store().clone())
            .await
            .caused_by(trc::location!())?;
        for (deletion, is_clear) in settled {
            if !is_clear {
                self.purged.insert(deletion.id.clone());
                continue;
            }
            if let Err(err) = forget_removal(server, &deletion.id).await {
                trc::error!(err.details("A mail deletion will be tried again"));
                continue;
            }
            self.purged.remove(&deletion.id);
            self.unreported.insert(deletion.id.clone());
            self.report(directory, deletion).await;
        }
        Ok(true)
    }

    async fn report(&mut self, directory: &SesameDirectory, deletion: &MailDeletion) {
        match directory.finish_mail_deletion(&deletion.id).await {
            Ok(()) => {
                self.unreported.remove(&deletion.id);
                trc::event!(
                    Store(StoreEvent::DataStorePurged),
                    Details = "The mail of a deleted account is gone",
                );
            }
            Err(err) => {
                trc::error!(err.details("A finished mail deletion will be reported again"));
            }
        }
    }
}

async fn advance(
    server: &Server,
    directory: &SesameDirectory,
    deletion: &MailDeletion,
    unreadable: &mut AHashSet<QueueId>,
) -> trc::Result<Progress> {
    let (mailbox, person) = find_mailbox(server, &deletion.address).await?;
    let removal = read_removal(server, &deletion.id).await?;
    let recorded = match removal.as_ref().and_then(|removal| removal.account_id) {
        Some(account_id) if mailbox == Mailbox::Own(account_id) => Recorded::Same,
        Some(account_id) if read_object(server, account_id).await?.is_some() => Recorded::Other,
        _ => Recorded::Gone,
    };
    let moment = Moment {
        now: now(),
        grace: directory.cache_ttl().as_secs() + plan::GRACE_SECS,
        settle: server.core.jmap.upload_tmp_ttl + plan::SETTLE_MARGIN_SECS,
    };
    match next_step(
        deletion.deleted_at,
        removal.as_ref(),
        mailbox,
        recorded,
        moment,
    ) {
        Step::Wait => Ok(Progress::Waiting),
        Step::Refuse => Ok(Progress::Refused),
        Step::Remove(account_id) => {
            remove(server, deletion, account_id, person, removal).await?;
            Ok(Progress::Waiting)
        }
        Step::Purge => {
            let account_id = removal.as_ref().and_then(|removal| removal.account_id);
            let removed_at = removal
                .and_then(|removal| removal.removed_at)
                .unwrap_or(moment.now);
            let queue = clear_waiting_messages(server, deletion, account_id, removed_at).await?;
            if let Some(account_id) = account_id {
                let (from, to) = DeliveryResults::range(account_id, u64::MAX);
                server
                    .store()
                    .delete_range(from, to)
                    .await
                    .caused_by(trc::location!())?;
            }
            let is_clear = queue.left == 0 && queue.unreadable.is_empty();
            unreadable.extend(queue.unreadable);
            Ok(Progress::Settled { is_clear })
        }
    }
}

async fn read_object(server: &Server, account_id: u32) -> trc::Result<Option<Object>> {
    server
        .registry()
        .get(ObjectId::new(ObjectType::Account, account_id.into()))
        .await
        .caused_by(trc::location!())
}

async fn find_mailbox(server: &Server, address: &str) -> trc::Result<(Mailbox, Option<Person>)> {
    let (local_part, domain) = address
        .split_once('@')
        .ok_or_else(|| failed("A mail deletion has no usable address"))?;
    let domain_id = server
        .domain(domain)
        .await?
        .ok_or_else(|| failed("A mail deletion names a domain this engine does not serve"))?
        .id;
    let Some(owner) = server
        .registry()
        .primary_key(
            None,
            Property::Email,
            KeySerializer::new(local_part.len() + U32_LEN)
                .write(local_part.as_bytes())
                .write(domain_id)
                .finalize(),
        )
        .await
        .caused_by(trc::location!())?
    else {
        return Ok((Mailbox::Missing, None));
    };
    if owner.object() != ObjectType::Account {
        return Ok((Mailbox::Other, None));
    }
    let account_id = owner.id().document_id();
    let object = read_object(server, account_id)
        .await?
        .ok_or_else(|| failed("A mail deletion names an address without its account"))?;
    let user = match &object.inner {
        ObjectInner::Account(account) if let Account::User(user) = account.as_ref() => user.clone(),
        _ => return Ok((Mailbox::Other, None)),
    };
    if user.name.eq_ignore_ascii_case(local_part)
        && user.domain_id.document_id() == domain_id
        && user.roles == UserRoles::User
    {
        Ok((Mailbox::Own(account_id), Some(Person { object, user })))
    } else {
        Ok((Mailbox::Other, None))
    }
}

async fn remove(
    server: &Server,
    deletion: &MailDeletion,
    account_id: Option<u32>,
    person: Option<Person>,
    earlier: Option<Removal>,
) -> trc::Result<()> {
    let mut removal = Removal {
        account_id,
        group_ids: match &person {
            Some(person) => person
                .user
                .member_group_ids
                .iter()
                .map(|id| id.document_id())
                .collect(),
            None => earlier.map(|earlier| earlier.group_ids).unwrap_or_default(),
        },
        removed_at: None,
    };
    write_removal(server, &deletion.id, &removal).await?;

    if let Some(account_id) = account_id {
        if let Some(person) = &person {
            delete_account(server, account_id, &person.object).await?;
        }
        clear_waiting_messages(server, deletion, Some(account_id), now()).await?;
        destroy_mailbox(server, account_id, &removal.group_ids).await?;
        trc::event!(
            Store(StoreEvent::DataStorePurged),
            AccountId = account_id,
            Details = "The mailbox of a deleted account was removed",
        );
    } else {
        clear_waiting_messages(server, deletion, None, now()).await?;
    }

    removal.removed_at = Some(now());
    write_removal(server, &deletion.id, &removal).await
}

async fn delete_account(server: &Server, account_id: u32, object: &Object) -> trc::Result<()> {
    let id = Id::from(account_id);
    match server
        .registry()
        .write(RegistryWrite::Delete {
            object_id: ObjectId::new(ObjectType::Account, id),
            object: Some(object),
            allowed_orphan_types: LINKED_ACCOUNT_TYPES,
        })
        .await
        .caused_by(trc::location!())?
    {
        RegistryWriteResult::Success(_) | RegistryWriteResult::NotFound { .. } => {}
        _ => {
            return Err(failed(
                "The account of a deleted person could not be removed",
            ));
        }
    }
    let mut changes = CacheInvalidationBuilder::default();
    changes.process_delete(id, object);
    server.invalidate_caches(changes).await
}

async fn destroy_mailbox(server: &Server, account_id: u32, group_ids: &[u32]) -> trc::Result<()> {
    let mut changes = CacheInvalidationBuilder::default();
    for grantee_id in server.revoke_account_grants(account_id).await? {
        server.invalidate_grantee(&mut changes, grantee_id).await;
    }
    server.invalidate_caches(changes).await?;

    match server
        .destroy_account(&TaskDestroyAccount {
            account_id: account_id.into(),
            member_group_ids: Map::new(group_ids.iter().copied().map(Id::from).collect()),
            ..Default::default()
        })
        .await
    {
        Outcome::Done(tasks) if tasks.is_empty() => Ok(()),
        _ => Err(
            failed("The mailbox of a deleted person was not fully removed").account_id(account_id),
        ),
    }
}

async fn clear_waiting_messages(
    server: &Server,
    deletion: &MailDeletion,
    account_id: Option<u32>,
    removed_at: u64,
) -> trc::Result<Queue> {
    let mut queue = Queue::default();
    let mut found: Vec<QueueId> = Vec::new();
    server
        .store()
        .iterate(
            IterateParams::new(
                ValueKey::from(ValueClass::Queue(QueueClass::Message(0))),
                ValueKey::from(ValueClass::Queue(QueueClass::Message(u64::MAX))),
            )
            .ascending(),
            |key, value| {
                let queue_id = key.deserialize_be_u64(0)?;
                match read_queued(
                    <Archive<ArchiveBytes> as Deserialize>::deserialize(value).map(Some),
                ) {
                    Queued::Message(message, _) => {
                        match message_owner(&message, deletion, account_id, removed_at) {
                            Owner::Deleted => found.push(queue_id),
                            Owner::Unknown => queue.left += 1,
                            Owner::Other => {}
                        }
                    }
                    Queued::Unreadable if is_queued_by(queue_id, removed_at) => {
                        queue.unreadable.push(queue_id);
                    }
                    Queued::Unreadable | Queued::Gone => {}
                }
                Ok(true)
            },
        )
        .await
        .caused_by(trc::location!())?;

    for queue_id in found {
        match read_queued(server.read_message_archive_fresh(queue_id).await) {
            Queued::Message(message, version) => {
                let events = message.next_events();
                if MessageWrapper::new(*message, queue_id, Default::default())
                    .remove_registry(server, events, version)
                    .await
                    .failure("The message could not be removed")
                    .is_some()
                {
                    queue.left += 1;
                }
            }
            Queued::Gone => {}
            Queued::Unreadable => queue.unreadable.push(queue_id),
        }
    }
    Ok(queue)
}

async fn count_leftovers(server: &Server, directory: &SesameDirectory) -> trc::Result<()> {
    let mut addresses = Vec::new();
    for id in server
        .registry()
        .query::<Vec<Id>>(RegistryQuery::new(ObjectType::Account))
        .await
        .caused_by(trc::location!())?
    {
        if let Some(object) = read_object(server, id.document_id()).await?
            && let ObjectInner::Account(account) = &object.inner
            && let Account::User(user) = account.as_ref()
            && let Some(domain) = server.domain_by_id(user.domain_id.document_id()).await?
            && let Some(domain) = domain.names.first()
        {
            addresses.push(format!("{}@{domain}", user.name));
        }
    }
    let Some(counts) = directory.count_leftover_mailboxes(&addresses).await? else {
        trc::event!(
            TaskManager(TaskManagerEvent::TaskFailed),
            Details = NO_ANSWER,
        );
        return Ok(());
    };
    trc::event!(
        TaskManager(TaskManagerEvent::TaskQueued),
        Details = "Mailboxes left over from deleted accounts",
        Total = counts.leftover,
    );
    Ok(())
}

fn removal_class(id: &str) -> ValueClass {
    let mut key = Vec::with_capacity(id.len() + 1);
    key.push(RECORD_KIND);
    key.extend_from_slice(id.as_bytes());
    ValueClass::Any(AnyClass {
        subspace: Subspace::System,
        key,
    })
}

async fn read_removal(server: &Server, id: &str) -> trc::Result<Option<Removal>> {
    server
        .store()
        .get_value_fresh::<Removal>(ValueKey::from(removal_class(id)))
        .await
        .caused_by(trc::location!())
}

async fn write_removal(server: &Server, id: &str, removal: &Removal) -> trc::Result<()> {
    let mut batch = BatchBuilder::new();
    batch.set(removal_class(id), removal.to_bytes());
    server
        .store()
        .write_batch(&mut batch)
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}

async fn forget_removal(server: &Server, id: &str) -> trc::Result<()> {
    let mut batch = BatchBuilder::new();
    batch.clear(removal_class(id));
    server
        .store()
        .write_batch(&mut batch)
        .await
        .caused_by(trc::location!())
        .map(|_| ())
}
