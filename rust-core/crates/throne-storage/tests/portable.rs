use serde_json::json;
use throne_config::from_value;
use throne_model::*;
use throne_storage::Store;

#[test]
fn portable_routes_resolve_by_unique_name_in_the_receiving_catalog() {
    let a = Store::memory().unwrap();
    let b = Store::memory().unwrap();
    a.defaults().unwrap();
    b.defaults().unwrap();
    let profile =
        from_value(json!({"type":"http","server":"one.example","server_port":443,"tag":"One"}))
            .unwrap();
    let sender = a.save_profile(None, 1, profile.clone()).unwrap();
    b.save_profile(
        None,
        1,
        from_value(json!({"type":"direct","tag":"Other"})).unwrap(),
    )
    .unwrap();
    let receiver = b.save_profile(None, 1, profile.clone()).unwrap();
    assert_ne!(sender, receiver);
    for raw in [false, true] {
        let r = Route {
            raw,
            name: "Via A".into(),
            default_outbound: Target::Profile(sender),
            rules: vec![Rule {
                domain_suffix: vec!["example.org".into()],
                outbound: Some(Target::Profile(sender)),
                ..Rule::default()
            }],
            ..Route::default()
        };
        let rid = a.save_route(None, &r).unwrap();
        for link in [false, true] {
            let data = a.export_route(rid, link).unwrap();
            let restored = b.importable_route(&data.0).unwrap();
            assert_eq!(restored.default_outbound, Target::Profile(receiver));
            assert_eq!(restored.rules[0].outbound, Some(Target::Profile(receiver)));
        }
    }
    let doc = r#"[{"outbound":"One","network":"tcp"}]"#;
    assert_eq!(
        b.importable_route(doc).unwrap().rules[0].outbound,
        Some(Target::Profile(receiver))
    );
    b.save_profile(None, 1, profile).unwrap();
    assert_eq!(b.importable_route(doc), Err(Error::Conflict));
    assert_eq!(
        b.importable_route(r#"[{"outbound":"missing"}]"#),
        Err(Error::NotFound)
    );
}
