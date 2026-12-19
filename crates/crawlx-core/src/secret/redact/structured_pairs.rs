#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn labeled_values_follow_artifact_and_canonical_policy() {
    let r = Redactor::with_extra_deny_names(["session-id"]);
    let raw = r#"[{"name":" C\u006fokie ","value":"sample"},{"name":"session_id","value":[7]}]"#;
    assert!(r.verify_canonical(raw.as_bytes()).is_err());
    assert!(r
        .verify_canonical_jsonl_owned(format!("{{}}\n{raw}\n").into_bytes())
        .is_err());
    let masked = r.redact_artifact(raw.as_bytes()).unwrap();
    let json: Value = serde_json::from_slice(masked.as_ref()).unwrap();
    assert_eq!(json[0]["value"], REDACTED);
    assert_eq!(json[1]["value"], REDACTED);
    assert_eq!(r.redact_text(raw).as_inner().as_bytes(), masked.as_ref());
    assert_eq!(
        r.verify_canonical(masked.as_ref()).unwrap().as_ref(),
        masked.as_ref()
    );
    assert_eq!(
        r.redact_artifact(masked.as_ref()).unwrap().as_ref(),
        masked.as_ref()
    );
    let clean = br#"[{"name":"Content-Type","value":"text/plain"}, {"name":7,"value":2},{"value":3}]"#;
    assert_eq!(r.redact_artifact(clean).unwrap().as_ref(), clean);
}

fn masked_json(r: &Redactor, raw: &str) -> Value {
    let masked = r.redact_artifact(raw.as_bytes()).unwrap();
    assert_eq!(r.redact_text(raw).as_inner().as_bytes(), masked.as_ref());
    serde_json::from_slice(masked.as_ref()).unwrap()
}

#[test]
fn a_null_paired_value_is_masked_but_still_approved_as_canonical_data() {
    let r = Redactor::new();
    let raw = r#"[{"name":"Authorization","value":null},{"name":"Accept","value":null}]"#;
    let json = masked_json(&r, raw);
    assert_eq!(json[0]["value"], REDACTED);
    assert!(json[1]["value"].is_null(), "a harmless pair keeps its null");
    // canonical approval keeps exact bytes of a null; only a present value is refused
    assert_eq!(
        r.verify_canonical(raw.as_bytes()).unwrap().as_ref(),
        raw.as_bytes()
    );
    assert!(r
        .verify_canonical_jsonl_owned(format!("{raw}\n").into_bytes())
        .is_ok());
    assert!(r
        .verify_canonical(br#"{"name":"Authorization","value":false}"#)
        .is_err());
}

#[test]
fn member_order_and_escaped_member_names_do_not_hide_a_pair() {
    let r = Redactor::new();
    for raw in [
        r#"{"value":"sample","name":"Cookie"}"#,
        r#"{"n\u0061me":"Cookie","v\u0061lue":"sample"}"#,
        r#"{"v\u0061lue":"sample","n\u0061me":" cookie\t"}"#,
    ] {
        assert!(r.verify_canonical(raw.as_bytes()).is_err(), "{raw}");
        let json = masked_json(&r, raw);
        assert_eq!(json["value"], REDACTED, "{raw}");
        assert!(
            json["name"]
                .as_str()
                .unwrap()
                .trim()
                .eq_ignore_ascii_case("cookie"),
            "the label survives: {raw}"
        );
        assert!(r.verify_canonical(json.to_string().as_bytes()).is_ok(), "{raw}");
    }
    // only the exact lowercase `name` member labels a record
    for raw in [
        r#"{"Name":"Cookie","value":"sample"}"#,
        r#"{"name":["Cookie"],"value":"sample"}"#,
        r#"{"name":null,"value":"sample"}"#,
        r#"{"label":"Cookie","value":"sample"}"#,
    ] {
        assert_eq!(
            r.redact_artifact(raw.as_bytes()).unwrap().as_ref(),
            raw.as_bytes(),
            "{raw}"
        );
        assert!(r.verify_canonical(raw.as_bytes()).is_ok(), "{raw}");
    }
}

#[test]
fn operator_names_apply_to_pairs_on_every_row_of_a_stream() {
    let plain = Redactor::new();
    let custom = Redactor::with_extra_deny_names(["tenant-ref"]);
    let clean = "{\"n\":1}\n{\"name\":\"Content-Type\",\"value\":\"text/plain\"}\n";
    let raw = format!("{clean}{{\"name\":\"tenant_ref\",\"value\":\"sample\"}}\n");
    assert!(plain
        .verify_canonical_jsonl_owned(raw.clone().into_bytes())
        .is_ok());
    assert!(custom
        .verify_canonical_jsonl_owned(raw.clone().into_bytes())
        .is_err());
    assert_eq!(
        custom
            .verify_canonical_jsonl_owned(clean.as_bytes().to_vec())
            .unwrap()
            .as_ref(),
        clean.as_bytes()
    );
    // a masked derivative of the rejected row is approved on every row
    let row = r#"{"name":"tenant_ref","value":"sample"}"#;
    let masked = masked_json(&custom, row);
    assert_eq!(masked["value"], REDACTED);
    let derived = format!("{clean}{masked}\n");
    assert!(custom.verify_canonical_jsonl_owned(derived.into_bytes()).is_ok());
}

#[test]
fn nested_pairs_are_masked_and_neighbors_stay_useful() {
    let r = Redactor::with_extra_deny_names(["tenant-ref"]);
    let raw = r#"{"request":{"headers":[{"name":"Accept","value":"text/html"},{"name":"authorization","value":"sample-a"}]},"response":{"entries":[{"name":"tenant-ref","value":{"inner":"sample-b"}}],"headers":[{"name":"Content-Type","value":"text/plain"}]},"pair":{"name":"Cookie","value":{"name":"Accept","value":"sample-c"}}}"#;
    assert!(r.verify_canonical(raw.as_bytes()).is_err());
    let json = masked_json(&r, raw);
    assert_eq!(json["request"]["headers"][0]["value"], "text/html");
    assert_eq!(json["request"]["headers"][1]["value"], REDACTED);
    assert_eq!(json["response"]["entries"][0]["value"], REDACTED);
    assert_eq!(json["response"]["headers"][0]["value"], "text/plain");
    assert_eq!(json["pair"]["value"], REDACTED);
    let text = json.to_string();
    for sample in ["sample-a", "sample-b", "sample-c"] {
        assert!(!text.contains(sample), "{sample}");
    }
    assert!(r.verify_canonical(text.as_bytes()).is_ok());
    assert_eq!(
        r.redact_artifact(text.as_bytes()).unwrap().as_ref(),
        text.as_bytes()
    );
}
