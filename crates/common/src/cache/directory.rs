/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Server, auth::DomainCache, cache::invalidate::CacheInvalidationBuilder,
    storage::encryption::PublicKeyParse,
};
use compact_str::CompactString;
use registry::{
    schema::{
        enums::{HeaderProtection, StorageQuota},
        prelude::{Object, ObjectInner, ObjectType},
        structs::{
            Account, Credential, EmailAlias, EncryptionAtRest, EncryptionSettings, GroupAccount,
            PasswordCredential, PublicKey, Roles, UserAccount, UserRoles,
        },
    },
    types::{datetime::UTCDateTime, id::ObjectId, list::List},
};
use std::{future::Future, sync::Arc, time::Duration};
use store::registry::write::{RegistryWrite, RegistryWriteResult};
// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL
#[cfg(feature = "enterprise")]
use registry::schema::enums::TenantStorageQuota;
// SPDX-SnippetEnd
use trc::AddContext;
use types::id::Id;

const SYNC_RETRIES: u32 = 6;

pub struct AccountWithId {
    pub id: u32,
    pub account: Account,
}

impl Server {
    pub async fn synchronize_account(
        &self,
        account: directory::Account,
    ) -> trc::Result<AccountWithId> {
        retry_when_changed(
            || Box::pin(self.sync_account(account.clone())),
            || self.forget_missing_addresses(&account),
        )
        .await
    }

    async fn forget_missing_addresses(&self, account: &directory::Account) -> trc::Result<()> {
        let (local, domain) = self.validate_address(&account.email).await?;
        self.invalidate_local_negative_account_cache(local, domain.id);
        for alias in &account.email_aliases {
            if let Some((local, domain)) = self.validate_alias(alias).await? {
                self.invalidate_local_negative_account_cache(local, domain.id);
            }
        }
        Ok(())
    }

    pub async fn synchronize_group(&self, group: directory::Group) -> trc::Result<u32> {
        Box::pin(self.sync_group(group)).await
    }

    async fn sync_account(&self, account: directory::Account) -> trc::Result<AccountWithId> {
        let (local, domain) = self.validate_address(&account.email).await?;

        match self
            .account_id_from_parts(local, domain.id)
            .await
            .caused_by(trc::location!())?
        {
            Some(account_id) => {
                let current_account = self
                    .registry()
                    .get(ObjectId::new(ObjectType::Account, account_id.into()))
                    .await
                    .caused_by(trc::location!())?
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details("Account ID from directory does not exist in registry")
                            .ctx(trc::Key::AccountName, account.email.clone())
                            .ctx(trc::Key::AccountId, account_id)
                    })?;
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return Account::from(current_account)
                        .into_user()
                        .map(|account| AccountWithId {
                            id: account_id,
                            account: Account::User(account),
                        })
                        .ok_or_else(|| {
                            trc::AuthEvent::Error
                                .into_err()
                                .details(
                                    "Account ID from directory does not correspond to a user account",
                                )
                                .ctx(trc::Key::AccountName, account.email.clone())
                                .ctx(trc::Key::AccountId, account_id)
                        });
                }
                // SPDX-SnippetEnd

                let current_user = match &current_account.inner {
                    ObjectInner::Account(current) if let Account::User(user) = current.as_ref() => {
                        user
                    }
                    _ => {
                        return Err(trc::AuthEvent::Error
                            .into_err()
                            .details(
                                "Account ID from directory does not correspond to a user account",
                            )
                            .ctx(trc::Key::AccountName, account.email.clone())
                            .ctx(trc::Key::AccountId, account_id));
                    }
                };

                let secret = account
                    .secret
                    .filter(|secret| secret != current_user.password().unwrap_or_default());
                let description = account
                    .description
                    .filter(|description| current_user.description.as_ref() != Some(description));
                let mut new_aliases = Vec::new();
                let mut desired_alias_keys = Vec::new();
                for alias in &account.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(alias).await?
                        && alias_domain.is_same_tenant(&domain)
                    {
                        let local_lc = local.to_ascii_lowercase();
                        desired_alias_keys.push((local_lc.clone(), Id::from(alias_domain.id)));
                        if self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                        {
                            new_aliases.push(EmailAlias {
                                name: local.to_string(),
                                domain_id: Id::from(alias_domain.id),
                                enable: true,
                                description: None,
                            });
                        }
                    }
                }
                let remove_stale_aliases = account.authoritative_aliases
                    && current_user.aliases.iter().any(|existing| {
                        !desired_alias_keys.iter().any(|(name, dom_id)| {
                            existing.domain_id == *dom_id
                                && existing.name.eq_ignore_ascii_case(name)
                        })
                    });
                let desired_quota = account.quota_bytes.filter(|quota| {
                    current_user
                        .quotas
                        .get(&StorageQuota::MaxDiskQuota)
                        .copied()
                        != Some(*quota)
                });
                let new_encryption = self
                    .resolve_synced_encryption(
                        account_id,
                        &current_user.encryption_at_rest,
                        account.pgp_public_key.as_deref(),
                        account.pgp_fingerprint.as_deref(),
                    )
                    .await
                    .caused_by(trc::location!())?;
                let mut new_member_group_ids = None;
                if let Some(groups) = account.groups {
                    let mut member_group_ids = Vec::with_capacity(groups.len());
                    for email in groups {
                        member_group_ids.push(
                            self.synchronize_group(directory::Group {
                                email,
                                ..Default::default()
                            })
                            .await
                            .caused_by(trc::location!())?
                            .into(),
                        );
                    }
                    if current_user.member_group_ids.len() != member_group_ids.len()
                        || !current_user
                            .member_group_ids
                            .iter()
                            .all(|id| member_group_ids.contains(id))
                    {
                        new_member_group_ids = Some(member_group_ids);
                    }
                }

                let has_changes = secret.is_some()
                    || description.is_some()
                    || !new_aliases.is_empty()
                    || remove_stale_aliases
                    || desired_quota.is_some()
                    || new_encryption.is_some()
                    || new_member_group_ids.is_some();

                if has_changes {
                    let mut updated_account = current_user.clone();
                    if let Some(secret) = secret {
                        updated_account.set_password(secret);
                    }
                    if description.is_some() {
                        updated_account.description = description;
                    }
                    if remove_stale_aliases {
                        let retained: Vec<EmailAlias> = updated_account
                            .aliases
                            .into_iter()
                            .filter(|existing| {
                                desired_alias_keys.iter().any(|(name, dom_id)| {
                                    existing.domain_id == *dom_id
                                        && existing.name.eq_ignore_ascii_case(name)
                                })
                            })
                            .collect();
                        updated_account.aliases = List::from_iter(retained);
                    }
                    for alias in new_aliases {
                        updated_account.aliases.push(alias);
                    }
                    if let Some(quota) = desired_quota {
                        updated_account
                            .quotas
                            .set(StorageQuota::MaxDiskQuota, quota);
                    }
                    if let Some(encryption) = new_encryption {
                        updated_account.encryption_at_rest = encryption;
                    }
                    if let Some(member_group_ids) = new_member_group_ids {
                        updated_account.member_group_ids = member_group_ids.into();
                    }
                    let updated_account = Object::from(Account::User(updated_account));
                    match self
                        .registry()
                        .write(RegistryWrite::update(
                            Id::from(account_id),
                            &updated_account,
                            &current_account,
                        ))
                        .await
                        .caused_by(trc::location!())?
                    {
                        RegistryWriteResult::Success(id) => {
                            let mut invalidator = CacheInvalidationBuilder::default();
                            invalidator.process_update(id, &current_account, &updated_account);
                            self.invalidate_caches(invalidator)
                                .await
                                .caused_by(trc::location!())?;

                            Ok(AccountWithId {
                                id: id.document_id(),
                                account: updated_account.into(),
                            })
                        }
                        failure => Err(sync_failure(&failure)
                            .caused_by(trc::location!())
                            .details("Failed to synchronize account with directory")
                            .reason(failure)),
                    }
                } else {
                    Ok(AccountWithId {
                        id: account_id,
                        account: Account::from(current_account),
                    })
                }
            }
            None => {
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return Err(trc::AuthEvent::Error
                        .into_err()
                        .details(concat!(
                            "Accounts in this domain are provisioned through SCIM, ",
                            "just-in-time provisioning is disabled"
                        ))
                        .ctx(trc::Key::Domain, CompactString::from(domain.name())));
                }
                #[cfg(feature = "enterprise")]
                self.assert_can_provision(&domain, TenantStorageQuota::MaxAccounts)
                    .await?;
                // SPDX-SnippetEnd

                let mut aliases = Vec::with_capacity(account.email_aliases.len());
                for alias in account.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(&alias).await?
                        && alias_domain.is_same_tenant(&domain)
                        && self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                    {
                        aliases.push(EmailAlias {
                            name: local.to_string(),
                            domain_id: Id::from(alias_domain.id),
                            enable: true,
                            description: None,
                        });
                    }
                }
                let mut member_group_ids = Vec::new();
                for email in account.groups.unwrap_or_default() {
                    member_group_ids.push(
                        self.synchronize_group(directory::Group {
                            email,
                            ..Default::default()
                        })
                        .await
                        .caused_by(trc::location!())?
                        .into(),
                    );
                }
                let mut quotas = utils::map::vec_map::VecMap::new();
                if let Some(quota) = account.quota_bytes {
                    quotas.set(StorageQuota::MaxDiskQuota, quota);
                }
                let pgp_public_key = account.pgp_public_key;
                let pgp_fingerprint = account.pgp_fingerprint;
                let account = Object::from(Account::User(UserAccount {
                    name: local.to_string(),
                    domain_id: Id::from(domain.id),
                    aliases: aliases.into(),
                    created_at: UTCDateTime::now(),
                    description: account.description,
                    member_group_ids: member_group_ids.into(),
                    quotas,
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    member_tenant_id: domain.id_tenant.map(Id::from),
                    // SPDX-SnippetEnd
                    roles: UserRoles::User,
                    credentials: List::from_iter(account.secret.map(|secret| {
                        Credential::Password(PasswordCredential {
                            credential_id: 0u64.into(),
                            secret,
                            ..Default::default()
                        })
                    })),
                    ..Default::default()
                }));

                match self
                    .registry()
                    .write(RegistryWrite::insert(&account))
                    .await
                    .caused_by(trc::location!())?
                {
                    RegistryWriteResult::Success(id) => {
                        let mut invalidator = CacheInvalidationBuilder::default();
                        invalidator.process_create(&account);
                        self.invalidate_caches(invalidator)
                            .await
                            .caused_by(trc::location!())?;

                        let account_id = id.document_id();
                        if pgp_public_key.is_some() {
                            let stored_account = self
                                .registry()
                                .get(ObjectId::new(ObjectType::Account, Id::from(account_id)))
                                .await
                                .caused_by(trc::location!())?
                                .ok_or_else(|| {
                                    trc::AuthEvent::Error
                                        .into_err()
                                        .details("Newly created account could not be reloaded for encryption sync")
                                        .ctx(trc::Key::AccountId, account_id)
                                })?;
                            let encryption = self
                                .resolve_synced_encryption(
                                    account_id,
                                    &EncryptionAtRest::Disabled,
                                    pgp_public_key.as_deref(),
                                    pgp_fingerprint.as_deref(),
                                )
                                .await
                                .caused_by(trc::location!())?
                                .ok_or_else(|| {
                                    trc::AuthEvent::Error
                                        .into_err()
                                        .details("Encryption sync produced no encryption settings for new account")
                                        .ctx(trc::Key::AccountId, account_id)
                                })?;
                            let ObjectInner::Account(inner) = &stored_account.inner else {
                                return Err(trc::AuthEvent::Error
                                    .into_err()
                                    .details("Reloaded object is not an account")
                                    .ctx(trc::Key::AccountId, account_id));
                            };
                            let Account::User(user) = inner.as_ref() else {
                                return Err(trc::AuthEvent::Error
                                    .into_err()
                                    .details("Reloaded account is not a user account")
                                    .ctx(trc::Key::AccountId, account_id));
                            };
                            let mut with_enc = user.clone();
                            with_enc.encryption_at_rest = encryption;
                            let updated = Object::from(Account::User(with_enc));
                            match self
                                .registry()
                                .write(RegistryWrite::update(
                                    Id::from(account_id),
                                    &updated,
                                    &stored_account,
                                ))
                                .await
                                .caused_by(trc::location!())?
                            {
                                RegistryWriteResult::Success(upd_id) => {
                                    let mut enc_inv = CacheInvalidationBuilder::default();
                                    enc_inv.process_update(upd_id, &stored_account, &updated);
                                    self.invalidate_caches(enc_inv)
                                        .await
                                        .caused_by(trc::location!())?;
                                    return Ok(AccountWithId {
                                        id: account_id,
                                        account: updated.into(),
                                    });
                                }
                                failure => {
                                    return Err(sync_failure(&failure)
                                        .caused_by(trc::location!())
                                        .details("Failed to enable encryption at rest on newly created account")
                                        .reason(failure));
                                }
                            }
                        }

                        Ok(AccountWithId {
                            id: account_id,
                            account: account.into(),
                        })
                    }
                    failure => Err(sync_failure(&failure)
                        .caused_by(trc::location!())
                        .details("Failed to create account from directory")
                        .reason(failure)),
                }
            }
        }
    }

    async fn resolve_synced_encryption(
        &self,
        account_id: u32,
        current: &EncryptionAtRest,
        pgp_public_key: Option<&str>,
        pgp_fingerprint: Option<&str>,
    ) -> trc::Result<Option<EncryptionAtRest>> {
        let Some(armor) = pgp_public_key.map(str::trim).filter(|k| !k.is_empty()) else {
            return Ok(None);
        };
        let candidate_pk = PublicKey {
            account_id: Id::from(account_id),
            key: armor.to_string(),
            description: format!("sesame:{}", pgp_fingerprint.unwrap_or("active")),
            strict_key_wrap_encoding: false,
            authenticated_encryption: true,
            created_at: UTCDateTime::now(),
            ..Default::default()
        };
        let now = store::write::now();
        let parsed = candidate_pk.parse_keys(now).map_err(|err| {
            trc::AuthEvent::Error
                .into_err()
                .details("Rejected unparseable OpenPGP public key from directory")
                .reason(format!("{err:?}"))
        })?;
        if parsed.expires_at.is_some_and(|exp| exp <= now) {
            return Err(trc::AuthEvent::Error
                .into_err()
                .details("Rejected expired OpenPGP public key from directory"));
        }

        if let EncryptionAtRest::Enabled(settings) = current
            && let Some(existing_obj) = self
                .registry()
                .get(ObjectId::new(ObjectType::PublicKey, settings.public_key))
                .await
                .caused_by(trc::location!())?
            && let ObjectInner::PublicKey(existing_pk) = &existing_obj.inner
        {
            if existing_pk.key.trim() == armor
                && *settings == stored_mail_encryption(settings.public_key)
            {
                return Ok(None);
            }
            if existing_pk.description.starts_with("sesame:") {
                let updated_pk_obj = Object::from(candidate_pk);
                match self
                    .registry()
                    .write(RegistryWrite::update(
                        settings.public_key,
                        &updated_pk_obj,
                        &existing_obj,
                    ))
                    .await
                    .caused_by(trc::location!())?
                {
                    RegistryWriteResult::Success(upd_id) => {
                        let mut inv = CacheInvalidationBuilder::default();
                        inv.process_update(upd_id, &existing_obj, &updated_pk_obj);
                        self.invalidate_caches(inv)
                            .await
                            .caused_by(trc::location!())?;
                        if *settings == stored_mail_encryption(settings.public_key) {
                            return Ok(None);
                        }
                        return Ok(Some(EncryptionAtRest::Enabled(stored_mail_encryption(
                            settings.public_key,
                        ))));
                    }
                    failure => {
                        return Err(sync_failure(&failure)
                            .caused_by(trc::location!())
                            .details("Failed to update OpenPGP public key from directory")
                            .reason(failure));
                    }
                }
            }
        }

        let pk_obj = Object::from(candidate_pk);
        match self
            .registry()
            .write(RegistryWrite::insert(&pk_obj))
            .await
            .caused_by(trc::location!())?
        {
            RegistryWriteResult::Success(id) => {
                let mut inv = CacheInvalidationBuilder::default();
                inv.process_create(&pk_obj);
                self.invalidate_caches(inv)
                    .await
                    .caused_by(trc::location!())?;
                Ok(Some(EncryptionAtRest::Enabled(stored_mail_encryption(
                    id.id().into(),
                ))))
            }
            failure => Err(sync_failure(&failure)
                .caused_by(trc::location!())
                .details("Failed to synchronize OpenPGP public key from directory")
                .reason(failure)),
        }
    }

    async fn sync_group(&self, group: directory::Group) -> trc::Result<u32> {
        let (local, domain) = self.validate_address(&group.email).await?;

        match self
            .account_id_from_parts(local, domain.id)
            .await
            .caused_by(trc::location!())?
        {
            Some(account_id) if group.description.is_none() && group.email_aliases.is_empty() => {
                match self
                    .try_account(account_id)
                    .await
                    .caused_by(trc::location!())?
                {
                    Some(account) if account.is_group_account() => Ok(account_id),
                    Some(_) => Err(trc::AuthEvent::Error
                        .into_err()
                        .details("Account ID from directory does not correspond to a group account")
                        .ctx(trc::Key::AccountName, group.email)
                        .ctx(trc::Key::AccountId, account_id)),
                    None => Err(trc::AuthEvent::Error
                        .into_err()
                        .details("Account ID from directory does not exist in registry")
                        .ctx(trc::Key::AccountName, group.email)
                        .ctx(trc::Key::AccountId, account_id)),
                }
            }
            Some(account_id) => {
                let current_account = self
                    .registry()
                    .get(ObjectId::new(ObjectType::Account, account_id.into()))
                    .await
                    .caused_by(trc::location!())?
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details("Account ID from directory does not exist in registry")
                            .ctx(trc::Key::AccountName, group.email.clone())
                            .ctx(trc::Key::AccountId, account_id)
                    })?;
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return if matches!(
                        &current_account.inner,
                        registry::schema::prelude::ObjectInner::Account(account)
                            if matches!(account.as_ref(), Account::Group(_))
                    ) {
                        Ok(account_id)
                    } else {
                        Err(trc::AuthEvent::Error
                            .into_err()
                            .details(
                                "Account ID from directory does not correspond to a group account",
                            )
                            .ctx(trc::Key::AccountName, group.email.clone())
                            .ctx(trc::Key::AccountId, account_id))
                    };
                }
                // SPDX-SnippetEnd

                let mut updated_account = Account::from(current_account.clone())
                    .into_group()
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details(
                                "Account ID from directory does not correspond to a group account",
                            )
                            .ctx(trc::Key::AccountName, group.email.clone())
                            .ctx(trc::Key::AccountId, account_id)
                    })?;

                let mut has_changes = false;
                if group.description.is_some() && group.description != updated_account.description {
                    updated_account.description = group.description;
                    has_changes = true;
                }
                for alias in group.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(&alias).await?
                        && alias_domain.is_same_tenant(&domain)
                        && self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                    {
                        updated_account.aliases.push(EmailAlias {
                            name: local.to_string(),
                            domain_id: Id::from(alias_domain.id),
                            enable: true,
                            description: None,
                        });
                        has_changes = true;
                    }
                }

                if has_changes {
                    let updated_account = Object::from(Account::Group(updated_account));
                    match self
                        .registry()
                        .write(RegistryWrite::update(
                            Id::from(account_id),
                            &updated_account,
                            &current_account,
                        ))
                        .await
                        .caused_by(trc::location!())?
                    {
                        RegistryWriteResult::Success(id) => {
                            let mut invalidator = CacheInvalidationBuilder::default();
                            invalidator.process_update(id, &current_account, &updated_account);
                            self.invalidate_caches(invalidator)
                                .await
                                .caused_by(trc::location!())?;

                            Ok(id.document_id())
                        }
                        failure => Err(trc::AuthEvent::Error
                            .into_err()
                            .caused_by(trc::location!())
                            .details("Failed to synchronize account with directory")
                            .reason(failure)),
                    }
                } else {
                    Ok(account_id)
                }
            }
            None => {
                // SPDX-SnippetBegin
                // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                // SPDX-License-Identifier: LicenseRef-SEL
                #[cfg(feature = "enterprise")]
                if domain.allows_scim_provisioning() && self.core.is_enterprise_edition() {
                    return Err(trc::AuthEvent::Error
                        .into_err()
                        .details(concat!(
                            "Groups in this domain are provisioned through SCIM, ",
                            "just-in-time provisioning is disabled"
                        ))
                        .ctx(trc::Key::Domain, CompactString::from(domain.name())));
                }
                #[cfg(feature = "enterprise")]
                self.assert_can_provision(&domain, TenantStorageQuota::MaxGroups)
                    .await?;
                // SPDX-SnippetEnd

                let mut aliases = Vec::with_capacity(group.email_aliases.len());
                for alias in group.email_aliases {
                    if let Some((local, alias_domain)) = self.validate_alias(&alias).await?
                        && alias_domain.is_same_tenant(&domain)
                        && self
                            .rcpt_id_from_parts(local, alias_domain.id)
                            .await?
                            .is_none()
                    {
                        aliases.push(EmailAlias {
                            name: local.to_string(),
                            domain_id: Id::from(alias_domain.id),
                            enable: true,
                            description: None,
                        });
                    }
                }

                let account = Object::from(Account::Group(GroupAccount {
                    name: local.to_string(),
                    domain_id: Id::from(domain.id),
                    aliases: aliases.into(),
                    created_at: UTCDateTime::now(),
                    description: group.description,
                    // SPDX-SnippetBegin
                    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
                    // SPDX-License-Identifier: LicenseRef-SEL
                    #[cfg(feature = "enterprise")]
                    member_tenant_id: domain.id_tenant.map(Id::from),
                    // SPDX-SnippetEnd
                    roles: Roles::Default,
                    ..Default::default()
                }));

                match self
                    .registry()
                    .write(RegistryWrite::insert(&account))
                    .await
                    .caused_by(trc::location!())?
                {
                    RegistryWriteResult::Success(id) => {
                        let mut invalidator = CacheInvalidationBuilder::default();
                        invalidator.process_create(&account);
                        self.invalidate_caches(invalidator)
                            .await
                            .caused_by(trc::location!())?;

                        Ok(id.document_id())
                    }
                    failure => Err(trc::AuthEvent::Error
                        .into_err()
                        .caused_by(trc::location!())
                        .details("Failed to create account from directory")
                        .reason(failure)),
                }
            }
        }
    }

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    async fn assert_can_provision(
        &self,
        domain: &DomainCache,
        quota: TenantStorageQuota,
    ) -> trc::Result<()> {
        if !self.core.is_enterprise_edition() {
            return Ok(());
        }
        if !self.can_create_account().await? {
            return Err(trc::AuthEvent::Error
                .into_err()
                .details("Account creation not possible: license key account limit reached"));
        }
        if let Some(tenant_id) = domain.id_tenant
            && let Some(reached) = self
                .tenant_quota_reached(tenant_id, quota)
                .await
                .caused_by(trc::location!())?
        {
            return Err(trc::AuthEvent::Error
                .into_err()
                .details(format!(
                    "Account creation not possible: tenant quota of {} {} reached",
                    reached.limit, reached.objects
                ))
                .ctx(trc::Key::Domain, CompactString::from(domain.name()))
                .ctx(trc::Key::Limit, reached.limit));
        }
        Ok(())
    }
    // SPDX-SnippetEnd

    async fn validate_address<'x>(
        &self,
        email: &'x str,
    ) -> trc::Result<(&'x str, Arc<DomainCache>)> {
        if email.is_empty() {
            return Err(trc::AuthEvent::Error
                .into_err()
                .details("Account email cannot be empty"));
        }
        match email.rsplit_once('@') {
            Some((local, domain)) => self
                .domain(domain)
                .await
                .caused_by(trc::location!())?
                .map(|domain| (local, domain))
                .ok_or_else(|| {
                    trc::AuthEvent::Error
                        .into_err()
                        .details("Account domain does not exist or has been disabled")
                        .ctx(trc::Key::Domain, CompactString::from(domain))
                }),
            None => {
                trc::event!(
                    Auth(trc::AuthEvent::Warning),
                    AccountName = CompactString::from(email),
                    Details = "Directory account is not an email, appended default domain",
                );
                self.domain_by_id(self.core.email.default_domain_id)
                    .await
                    .caused_by(trc::location!())?
                    .ok_or_else(|| {
                        trc::AuthEvent::Error
                            .into_err()
                            .details("Default domain does not exist or has been disabled")
                            .ctx(trc::Key::Id, self.core.email.default_domain_id)
                    })
                    .map(|domain| (email, domain))
            }
        }
    }

    async fn validate_alias<'x>(
        &self,
        email: &'x str,
    ) -> trc::Result<Option<(&'x str, Arc<DomainCache>)>> {
        match email.rsplit_once('@') {
            Some((local, domain)) => self
                .domain(domain)
                .await
                .caused_by(trc::location!())
                .map(|domain| domain.map(|domain| (local, domain))),
            None => Ok(None),
        }
    }
}

fn sync_failure(failure: &RegistryWriteResult) -> trc::Error {
    match failure {
        RegistryWriteResult::PrimaryKeyConflict { .. } => {
            trc::StoreEvent::AssertValueFailed.into_err()
        }
        _ => trc::AuthEvent::Error.into_err(),
    }
}

async fn retry_when_changed<T, A, F>(
    mut attempt: impl FnMut() -> A,
    forget: impl Fn() -> F,
) -> trc::Result<T>
where
    A: Future<Output = trc::Result<T>>,
    F: Future<Output = trc::Result<()>>,
{
    for retry in 0..SYNC_RETRIES {
        match attempt().await {
            Err(err) if err.is_assertion_failure() => {
                tokio::time::sleep(Duration::from_millis(10 << retry)).await;
                forget().await?;
            }
            result => return result,
        }
    }
    attempt().await
}

fn stored_mail_encryption(public_key: Id) -> EncryptionSettings {
    EncryptionSettings {
        public_key,
        header_protection: HeaderProtection::Baseline,
        encrypt_on_append: true,
        allow_spam_training: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{EmailAddress, EmailAddressRef};
    use crate::storage::encryption::AccountEncryption;
    use mail_parser::MessageParser;
    use registry::schema::prelude::Property;
    use std::cell::Cell;
    use utils::cache::CacheWithTtl;

    fn changed() -> trc::Error {
        trc::StoreEvent::AssertValueFailed
            .into_err()
            .caused_by(trc::location!())
    }

    #[tokio::test]
    async fn an_account_changed_by_another_request_is_read_again() {
        let calls = Cell::new(0);
        let result = retry_when_changed(
            || {
                calls.set(calls.get() + 1);
                let call = calls.get();
                async move { if call < 3 { Err(changed()) } else { Ok(call) } }
            },
            || async { Ok(()) },
        )
        .await;
        assert_eq!(result.unwrap(), 3);
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn an_address_remembered_as_missing_is_looked_up_again() {
        let missing: CacheWithTtl<EmailAddress, ()> = CacheWithTtl::new(1024, 64);
        let address = EmailAddressRef::new("ada", 1);
        missing.insert(EmailAddress::new("ada", 1), (), Duration::from_secs(3600));
        assert!(missing.get(&address).is_some());
        let result = retry_when_changed(
            || async {
                if missing.get(&address).is_some() {
                    Err(changed())
                } else {
                    Ok(7)
                }
            },
            || async {
                missing.remove(&address);
                Ok(())
            },
        )
        .await;
        assert_eq!(result.unwrap(), 7);
    }

    #[tokio::test]
    async fn other_errors_are_not_repeated() {
        let calls = Cell::new(0);
        let result: trc::Result<()> = retry_when_changed(
            || {
                calls.set(calls.get() + 1);
                async { Err(trc::AuthEvent::Failed.into_err()) }
            },
            || async { Ok(()) },
        )
        .await;
        assert!(
            result
                .unwrap_err()
                .matches(trc::EventType::Auth(trc::AuthEvent::Failed))
        );
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn an_account_that_keeps_changing_ends_in_an_error() {
        let calls = Cell::new(0);
        let result: trc::Result<()> = retry_when_changed(
            || {
                calls.set(calls.get() + 1);
                async { Err(changed()) }
            },
            || async { Ok(()) },
        )
        .await;
        assert!(result.unwrap_err().is_assertion_failure());
        assert_eq!(calls.get(), SYNC_RETRIES + 1);
    }

    #[test]
    fn only_a_name_taken_meanwhile_counts_as_changed() {
        let taken = RegistryWriteResult::PrimaryKeyConflict {
            property: Property::Name,
            existing_id: ObjectId::new(ObjectType::Account, Id::from(1u32)),
        };
        assert!(sync_failure(&taken).is_assertion_failure());
        for failure in [
            RegistryWriteResult::NotSupported,
            RegistryWriteResult::ValidationError { errors: Vec::new() },
            RegistryWriteResult::InvalidForeignKey {
                object_id: ObjectId::new(ObjectType::Domain, Id::from(1u32)),
            },
        ] {
            assert!(!sync_failure(&failure).is_assertion_failure());
        }
    }

    const PUBLIC_KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\
\n\
mDMEazWZMhYJKwYBBAHaRw8BAQdALJ7uMPVahh9f56JG08n1DcIoO6IbS1n5HbBv\n\
O+52PNi0EjxhZGFAZXhhbXBsZS50ZXN0PoiTBBMWCgA7FiEEtdYi0HRGCz12M5hb\n\
f8qe2GIJf7YFAms1mTICGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQ\n\
f8qe2GIJf7Y6BwEAr4L8qfZ4iFz/zMxMDktCJ2WAGY7pom/Fj7kTKaq619ABAMQ5\n\
xsaL5zxp2fBQmjGxz+z1pMKc13nMYukf4f0KuqcJuDgEazWZMhIKKwYBBAGXVQEF\n\
AQEHQPCoFDJKfADPvZ4B05xzhm84r45xn2XETsZ99cO8rVNZAwEIB4h4BBgWCgAg\n\
FiEEtdYi0HRGCz12M5hbf8qe2GIJf7YFAms1mTICGwwACgkQf8qe2GIJf7Yn/QD/\n\
WzQSYgBZ36tkROD+k5JWdsY0KyRSY42vQwp1bszfu2YBANolgNk0MJ+sJYKnXQAU\n\
UY3qiN91OxWKK+QCnDcoiBoM\n\
=/Eqn\n\
-----END PGP PUBLIC KEY BLOCK-----";

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn stored_mail_hides_its_subject() {
        let public_key = PublicKey {
            key: PUBLIC_KEY.to_string(),
            authenticated_encryption: true,
            ..Default::default()
        };
        let message = MessageParser::default()
            .parse("From: <someone@partner.test>\r\nTo: <ada@example.test>\r\nSubject: Fictional plans\r\nThread-Topic: Fictional plans\r\nOriginal-Subject: Fictional plans\r\nKeywords: Fictional label\r\n\r\nSee you there.\r\n")
            .unwrap();
        let settings = stored_mail_encryption(Id::from(1u32));
        let stored = AccountEncryption::build(&settings, Some(&public_key), NOW)
            .encrypt(&message, NOW)
            .unwrap()
            .message;
        let stored = String::from_utf8(stored).unwrap();
        assert!(!stored.contains("Fictional"), "{stored}");
        assert!(stored.contains("Subject: [...]"), "{stored}");
        assert!(stored.contains("From: <someone@partner.test>"), "{stored}");
    }

    #[test]
    fn an_account_that_shows_subjects_is_updated() {
        let current = stored_mail_encryption(Id::from(1u32));
        let earlier = EncryptionSettings {
            header_protection: HeaderProtection::NoConfidentiality,
            ..current.clone()
        };
        assert!(earlier != stored_mail_encryption(earlier.public_key));
        assert!(current == stored_mail_encryption(current.public_key));
    }
}
