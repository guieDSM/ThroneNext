use serde_json::json;
use throne_config::{from_value, selector_plan};
use throne_model::*;
use throne_storage::Store;

#[test]
fn ranking_and_failures_observe_expiry_and_group_limits() {
    let db = Store::memory().unwrap();
    db.defaults().unwrap();
    let gid = db.groups().unwrap()[0].id;
    let mut ids = vec![];
    for (i, ms) in [Some(123), None, Some(11), Some(32)]
        .into_iter()
        .enumerate()
    {
        let p=from_value(json!({"type":"socks","tag":format!("Host-{i}"),"server":"node.example","server_port":1080})).unwrap();
        let id = db.save_profile(None, gid, p).unwrap();
        db.save_test(
            TestKind::Url,
            &TestResult {
                profile_id: id,
                latency_ms: ms,
                ..Default::default()
            },
        )
        .unwrap();
        ids.push(id);
    }
    let policy = |valid| {
        from_value(json!({"type":"autoselector","name_filter":"^host","gid":gid,
            "result_validity_mins":valid,"mode":"throne","balance_mode":"connection","pool_cap":3,"build_limit":2})).unwrap()
    };
    let id = db.save_profile(None, gid, policy(60)).unwrap();
    let plan = selector_plan(&db, id).unwrap();
    assert_eq!(plan.built, [ids[2], ids[3]]);
    assert!(
        plan.rejected
            .iter()
            .any(|v| v.id == ids[1] && v.reason == SkipReason::Unavailable)
    );
    db.selector_built(id, &plan.built).unwrap();
    db.selector_built(id, &plan.built).unwrap();
    db.record_recheck(id, &plan.built, &[], true).unwrap();
    assert_eq!(selector_plan(&db, id).unwrap().built, plan.built);
    db.record_recheck(id, &plan.built, &[(ids[3], 30)], true)
        .unwrap();
    assert_eq!(selector_plan(&db, id).unwrap().built, [ids[3], ids[0]]);
    let history = db.selector_history(id).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!((history[0].builds, history[0].fails), (2, 1));
    db.save_profile(Some(id), gid, policy(0)).unwrap();
    let untested = selector_plan(&db, id).unwrap();
    assert!(untested.fresh.is_empty());
    assert_eq!(untested.built, [ids[0], ids[1]]);
    assert!(
        untested
            .rejected
            .iter()
            .any(|v| v.reason == SkipReason::PoolLimit)
    );
}
