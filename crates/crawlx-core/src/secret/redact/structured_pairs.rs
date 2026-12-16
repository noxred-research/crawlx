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
