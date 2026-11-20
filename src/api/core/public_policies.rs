//! Kount: Bitwarden's public policies API (apps/vaultwarden-kount/README.md § The routes; plan D24).
//!
//! `GET /public/policies`, `GET /public/policies/<type>`, `PUT /public/policies/<type>`, under the organisation
//! API key's token. One Kount deviation, never filed upstream: `PUT` writes only ActivateAutofill (11),
//! ResetPassword (8) and MaximumVaultTimeout (9). Upstream's Owner policy route has enforcement side effects
//! this route would skip — enabling 2FA or SingleOrg revokes members — and Kount Protect needs only these three.
//! Policy 9 is written only with the data Kount Protect sets, checked strictly on an enabled and a disabled
//! write alike (exactly `minutes` 1–1440, `action` "lock", `type` "custom"), and its write is ONE transaction
//! holding both the row's replacement and the move of every member's revision, so a running client fetches the
//! change at its next ordinary sync and a failure leaves nothing changed (`save_cap_policy`).

use chrono::{TimeDelta, Utc};
use diesel::{connection::Connection, prelude::*};
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{
    PublicToken,
    public_models::{bad_body, list_json},
};
use crate::{
    CONFIG,
    api::{ApiResult, JsonResult},
    db::{
        DbConn,
        models::{OrgPolicy, OrgPolicyId, OrgPolicyType, UserId},
        schema::{org_policies, organizations, users, users_organizations},
    },
    error::MapResult,
};

pub(super) fn routes() -> Vec<Route> {
    routes![list_policies, get_policy, put_policy]
}

/// `PolicyUpdateRequestModel`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublicPolicyUpdate {
    enabled: bool,
    data: Option<Value>,
}

/// `PolicyResponseModel`.
fn policy_json(policy: &OrgPolicy) -> Value {
    json!({
        "object": "policy",
        "id": policy.uuid,
        "type": policy.atype,
        "enabled": policy.enabled,
        "data": serde_json::from_str::<Value>(&policy.data).unwrap_or(Value::Null),
    })
}

#[get("/public/policies")]
async fn list_policies(token: PublicToken, conn: DbConn) -> JsonResult {
    let data = OrgPolicy::find_by_org(&token.0, &conn).await.iter().map(policy_json).collect();
    Ok(Json(list_json(data)))
}

/// Any stored type is readable, matched by its integer (a row of a type this build no longer knows included).
#[get("/public/policies/<pol_type>")]
async fn get_policy(pol_type: i32, token: PublicToken, conn: DbConn) -> JsonResult {
    let Some(policy) = OrgPolicy::find_by_org(&token.0, &conn).await.into_iter().find(|p| p.atype == pol_type) else {
        err_code!("Policy not found.", format!("policy type {pol_type}"), 404)
    };
    Ok(Json(policy_json(&policy)))
}

/// The maximum-timeout policy's data, exactly `{"minutes": 1–1440, "action": "lock", "type": "custom"}` —
/// the only shape Kount Protect writes. `None` is anything else: a missing or extra key, a `minutes` that is
/// not an integer in range (a float or a string included), another action, or another timeout mode.
fn cap_minutes(data: Option<&Value>) -> Option<i64> {
    let obj = data?.as_object()?;
    if obj.len() != 3 || obj.get("action")?.as_str()? != "lock" || obj.get("type")?.as_str()? != "custom" {
        return None;
    }
    let minutes = obj.get("minutes")?.as_i64()?;
    if !(1..=1440).contains(&minutes) {
        return None;
    }
    Some(minutes)
}

/// Kount: the whole policy-9 write — the row and every member's revision — in ONE database transaction.
///
/// Upstream's `OrgPolicy::save` replaces a row with a DELETE and an INSERT that each commit on their own
/// (`db/models/org_policy.rs`), and no policy route moves a revision, so this route does both itself for
/// policy 9: inside one transaction the existing row's uuid is re-read (the replacement keeps the row's
/// identity), the row is replaced, and `users.updated_at` — the revision the clients read — is moved for
/// every member of the organisation (`users_organizations`, every status: a member with no device included)
/// in ONE organisation-scoped UPDATE. Any error anywhere inside rolls all of it back and answers an error,
/// never a 200: the previous row, its data and its uuid stand and no revision moved. An organisation with no
/// members updates no user row and succeeds. Members of another organisation are never touched.
///
/// The revision written is `max(now + 1 ms, the latest member revision + 1 ms)`, so it moves strictly
/// forward even when two writes fall inside one millisecond of the revision-date endpoint's precision
/// (`api/core/accounts.rs` returns `updated_at` in epoch milliseconds) and never lands behind — or level
/// with — a revision a client already read.
///
/// The transaction's order (round 60; the stamps a client compares are `users.updated_at`, so a stamp that
/// lands behind one already committed would leave a client believing it is in step):
///
/// 1. The organisation's own row, locked FIRST by a no-op write of one of its columns (no backend-specific
///    locking clause, so it holds on every backend this build supports). Every policy-9 write of one
///    organisation therefore runs one at a time, and a second FIRST writer's re-read of the kept uuid sees
///    the first's committed row — two first writers give the row ONE id, never two.
/// 2. The row's replacement (the kept uuid, the delete, the insert), under that one lock.
/// 3. Only THEN every member's user row, each locked by its own no-op write, in ascending uuid order. The
///    order is global, so two organisations writing at once — sharing a member or not — can never deadlock
///    on it; and the locks are still taken BEFORE the stamps are read, so a writer that waited sees what
///    the other left and never moves a shared member's revision backwards. Taking them here keeps the
///    replacement out of their hold: each member's lock lasts from its own acquisition through the rest of
///    this loop (a later member another writer holds is waited for with the earlier ones held), the stamp
///    read, the one UPDATE and the commit — so an ordinary vault write of a member (upstream's
///    `User::update_uuid_revision`, which samples its clock BEFORE it waits on the row) waits on it for that
///    and no more. The race that remains — that writer
///    then overwriting this newer stamp with its own earlier one — is named in the plan's release record
///    (T6.3), not closed here.
/// 4. With every lock held: the members' stamps are read, and only THEN is the clock sampled and the one
///    revision write made, as `max(now + 1 ms, the latest stamp + 1 ms)`. Reading the stamps after the
///    locks means the value written is forward of every revision already committed; the `+ 1 ms` on the
///    clock keeps a device's revision check that began in the same millisecond, just before the sample,
///    from tying the new stamp (the endpoint answers in epoch milliseconds, and a client reads a stamp no
///    later than the one it holds as "in step").
async fn save_cap_policy(policy: OrgPolicy, conn: &DbConn) -> ApiResult<OrgPolicy> {
    conn.run(move |conn| {
        conn.transaction::<_, diesel::result::Error, _>(|conn| {
            let mut policy = policy;
            // 1. The organisation's row: a write of a column to itself, whose only effect is its row lock.
            diesel::update(organizations::table.filter(organizations::uuid.eq(&policy.org_uuid)))
                .set(organizations::uuid.eq(organizations::uuid))
                .execute(conn)?;

            // 2. The row's replacement, keeping its identity.
            let kept: Option<OrgPolicyId> = org_policies::table
                .filter(org_policies::org_uuid.eq(&policy.org_uuid))
                .filter(org_policies::atype.eq(policy.atype))
                .select(org_policies::uuid)
                .first(conn)
                .optional()?;
            if let Some(uuid) = kept {
                policy.uuid = uuid;
            }
            diesel::delete(
                org_policies::table
                    .filter(org_policies::org_uuid.eq(&policy.org_uuid))
                    .filter(org_policies::atype.eq(policy.atype)),
            )
            .execute(conn)?;
            diesel::insert_into(org_policies::table).values(&policy).execute(conn)?;

            // 3. Every member of the organisation (every status: a member with no device included), locked
            // one by one in ascending uuid order — the one order every writer of every organisation uses —
            // and only now, just before the stamps are read.
            let mut uuids: Vec<UserId> = users_organizations::table
                .filter(users_organizations::org_uuid.eq(&policy.org_uuid))
                .select(users_organizations::user_uuid)
                .load(conn)?;
            uuids.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
            uuids.dedup();
            for uuid in &uuids {
                diesel::update(users::table.filter(users::uuid.eq(uuid)))
                    .set(users::updated_at.eq(users::updated_at))
                    .execute(conn)?;
            }

            // 4. The stamps, then the clock, then the one revision write — every lock already held.
            if !uuids.is_empty() {
                let stamps: Vec<chrono::NaiveDateTime> = users::table
                    .filter(users::uuid.eq_any(uuids.clone()))
                    .select(users::updated_at)
                    .load(conn)?;
                let now = Utc::now().naive_utc();
                let latest = stamps.into_iter().max().unwrap_or(now);
                // One millisecond cannot overflow a stored timestamp in practice. The millisecond on the clock
                // too, so a check that began in the same millisecond cannot tie the new stamp.
                let next = (now + TimeDelta::milliseconds(1)).max(latest + TimeDelta::milliseconds(1));
                diesel::update(users::table.filter(users::uuid.eq_any(uuids)))
                    .set(users::updated_at.eq(next))
                    .execute(conn)?;
            }
            Ok(policy)
        })
    })
    .await
    .map_res("Error saving the maximum vault timeout policy")
}

#[put("/public/policies/<pol_type>", data = "<body>")]
async fn put_policy(
    pol_type: i32,
    body: Result<Json<PublicPolicyUpdate>, rocket::serde::json::Error<'_>>,
    token: PublicToken,
    conn: DbConn,
) -> JsonResult {
    let org_id = token.0;
    // The Kount guard: only the three policies Kount Protect sets, before any read or write.
    let pol_type_enum = match pol_type {
        8 => OrgPolicyType::ResetPassword,
        9 => OrgPolicyType::MaximumVaultTimeout,
        11 => OrgPolicyType::ActivateAutofill,
        _ => err_code!(
            "Only policies 8 (ResetPassword), 9 (MaximumVaultTimeout) and 11 (ActivateAutofill) can be written through this API.",
            400
        ),
    };
    let body = bad_body(body)?;

    let data = match pol_type_enum {
        OrgPolicyType::ResetPassword => {
            let auto_enroll = body.data.as_ref().and_then(|d| d.get("autoEnrollEnabled")).and_then(Value::as_bool);
            if body.enabled && auto_enroll.is_none() {
                err_code!("Policy 8 needs data.autoEnrollEnabled (a boolean).", 400)
            }
            // The Owner route's prerequisite, when the operator turned it on.
            if body.enabled && CONFIG.enforce_single_org_with_reset_pw_policy() {
                let single_org = OrgPolicy::find_by_org_and_type(&org_id, OrgPolicyType::SingleOrg, &conn).await;
                if !single_org.is_some_and(|p| p.enabled) {
                    err_code!(
                        "Single Organization policy is not enabled. It is mandatory for this policy to be enabled.",
                        400
                    )
                }
            }
            json!({ "autoEnrollEnabled": auto_enroll.unwrap_or(false) })
        }
        // Checked on the disabled write too: the switch-off keeps the data the clients read, and a row with
        // another shape is never stored. Nothing is read or written before this.
        OrgPolicyType::MaximumVaultTimeout => {
            let Some(minutes) = cap_minutes(body.data.as_ref()) else {
                err_code!("Policy 9 needs data {\"minutes\": 1–1440, \"action\": \"lock\", \"type\": \"custom\"}.", 400)
            };
            json!({ "minutes": minutes, "action": "lock", "type": "custom" })
        }
        _ => Value::Null,
    };

    // Policy 9 is written by this route's own transaction (`save_cap_policy`): the row's replacement AND the
    // move of every member's revision, or neither. Neither policy route moves a revision upstream, so without
    // the move a running client would learn of the cap only at its next full sync; and upstream's `save`
    // commits its DELETE and its INSERT separately, so without the transaction a failure between them would
    // leave the organisation with no row at all. Policies 8 and 11 keep upstream's `save`.
    if pol_type_enum == OrgPolicyType::MaximumVaultTimeout {
        let policy = OrgPolicy::new(org_id, pol_type_enum, body.enabled, serde_json::to_string(&data)?);
        return Ok(Json(policy_json(&save_cap_policy(policy, &conn).await?)));
    }

    let mut policy = match OrgPolicy::find_by_org_and_type(&org_id, pol_type_enum, &conn).await {
        Some(p) => p,
        None => OrgPolicy::new(org_id.clone(), pol_type_enum, false, "null".to_owned()),
    };
    policy.enabled = body.enabled;
    policy.data = serde_json::to_string(&data)?;
    policy.save(&conn).await?;
    Ok(Json(policy_json(&policy)))
}
