use throne_model::*;
use throne_storage::{Store, parse_otp};

const LEGACY: &str = r#"{
    "version":1,
    "otp":[
        {"name":"user","issuer":"demo","secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","algorithm":"SHA1","type":"hotp","counter":0,"digits":6},
        {"name":"admin","issuer":"lab","secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA512","type":"totp","digits":8,"period":30}
    ]
}"#;

#[test]
fn exchange_with_legacy_client_preserves_secrets_order_and_counters() {
    let db = Store::memory().unwrap();
    let ids = db.import_otp_batch(LEGACY).unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(db.otp_code(ids[0]).unwrap().code.0, "755224");
    for format in [OtpFormat::Migration, OtpFormat::Links, OtpFormat::Json] {
        let exported = db.export_otp_batch(&ids, format).unwrap();
        assert!(!format!("{exported:?}").contains("secret"));
        let copy = Store::memory().unwrap();
        let cloned = copy.import_otp_batch(&exported.0).unwrap();
        for (a, b) in ids.iter().zip(&cloned) {
            let original = parse_otp(&db.otp_export(*a).unwrap().0).unwrap();
            let copied = parse_otp(&copy.otp_export(*b).unwrap().0).unwrap();
            assert_eq!(original, copied);
        }
        assert_eq!(copy.otp_code(cloned[0]).unwrap().code.0, "287082");
    }
    let id = db
        .import_otp_batch("otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&period=60")
        .unwrap();
    assert_eq!(
        db.export_otp_batch(&id, OtpFormat::Migration),
        Err(Error::Unsupported)
    );
}

fn page(index: u8, name: u8, id: u8) -> String {
    let bytes = [
        10, 14, 10, 3, 1, 2, 3, 18, 1, name, 32, 1, 40, 1, 48, 2, 16, 1, 24, 2, 32, index, 40, id,
    ];
    format!("otpauth-migration://offline?data={}", standard64(&bytes))
}

#[test]
fn pages_must_be_unique_complete_and_belong_to_one_batch() {
    let db = Store::memory().unwrap();
    let a = page(0, b'a', 21);
    let b = page(1, b'b', 21);
    let other = page(1, b'b', 22);
    for bad in [
        a.clone(),
        format!("{a}\n{a}"),
        format!("{a}\n{other}"),
        format!("{a}\n{b}\n{a}"),
        format!("{a}\n{}", page(2, b'x', 21)),
    ] {
        assert!(db.import_otp_batch(&bad).is_err());
        assert!(db.list_otp().unwrap().is_empty());
    }
    assert_eq!(db.import_otp_batch(&format!("{b}\n{a}")).unwrap().len(), 2);
    assert_eq!(db.list_otp().unwrap()[0].name, "a");
}

#[test]
fn malformed_entries_do_not_leave_partial_imports() {
    let db = Store::memory().unwrap();
    for bad in [
        "otpauth://totp/good?secret=JBSWY3DPEHPK3PXP\notpauth://hotp/no-counter?secret=AA",
        r#"{"version":1,"otp":[{"name":"good","secret":"AA"},{"name":"bad","secret":"@!"}]}"#,
        r#"[{"type":"hotp","kind":"totp","secret":"AA","name":"bad"}]"#,
        "otpauth-migration://offline?data=ChAAAA==",
        "otpauth-migration://offline?data=/////////////////////w==",
    ] {
        assert!(db.import_otp_batch(bad).is_err());
    }
    assert!(db.list_otp().unwrap().is_empty());
}
