use critx_wire::{Action, Code, JsonLimits, Limits, Refusal, parse_bounded_json, read_packet};

/// Verifies: FND-02-1.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: malformed values must be refused"
)]
fn display_omits_values_and_bounds_only_the_rendered_location() {
    let secret = "private source value";
    let label = format!("field\n\u{1b}[2J{}", "β".repeat(1024));
    let error = critx_wire::validate_identifier(secret, &label).unwrap_err();
    let message = error.to_string();
    assert!(!message.contains(secret));
    assert!(!message.contains(char::is_control));
    assert!(message.contains("field\\n\\u{1b}"));
    assert!(message.len() < 512);
    let r = Refusal::limit("json/max_depth", None, &label);
    let text = r.to_string();
    assert!(text.contains('…'));
    assert!(!text.contains(char::is_control));
    let encoded = serde_json::to_value(&r).unwrap();
    assert_eq!(encoded.get("node_pointer"), Some(&serde_json::json!(label)));
    assert_eq!(encoded.get("next"), Some(&serde_json::json!("select_less")));
}

/// Verifies: FND-02-1.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn limit_names_the_budget_and_escaped_node() {
    let limits = JsonLimits {
        max_depth: 1,
        ..JsonLimits::default()
    };
    let input = br#"{"a/b~":[0]}"#;
    for (i, error) in [
        parse_bounded_json(input, limits).unwrap_err(),
        read_packet(
            input,
            None,
            &Limits {
                json: limits,
                ..Limits::default()
            },
        )
        .unwrap_err(),
    ]
    .into_iter()
    .enumerate()
    {
        let r = Refusal::from(error);
        assert_eq!((r.code, r.next), (Code::Limit, Action::SelectLess));
        assert_eq!(r.pointer, "/limits/json/max_depth");
        let message = r.to_string();
        assert!(message.contains("/limits/json/max_depth"));
        if i == 0 {
            assert!(message.contains("/a~1b~0/0"));
        }
        assert_eq!(
            r.node_pointer.as_deref(),
            Some(if i == 0 { "/a~1b~0/0" } else { "" })
        );
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn packet_keeps_json_syntax_position() {
    let input = b"{\n?}";
    let direct = Refusal::from(parse_bounded_json(input, JsonLimits::default()).unwrap_err());
    let packet = Refusal::from(read_packet(input, None, &Limits::default()).unwrap_err());
    assert_eq!(
        packet.position.as_ref().map(|p| (p.line, p.column)),
        Some((2, 1))
    );
    assert_eq!(packet, direct);
    assert!(packet.to_string().contains("line 2, byte column 1"));
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: both inputs exceed the format depth"
)]
fn a_caller_cannot_raise_the_packet_depth_ceiling() {
    let input = format!("{}0{}", "[".repeat(17), "]".repeat(17));
    for depth in [16, 64] {
        let mut limits = Limits::default();
        limits.json.max_depth = depth;
        let r = Refusal::from(read_packet(input.as_bytes(), None, &limits).unwrap_err());
        assert_eq!(r.pointer, "/limits/packet/max_depth");
        assert_eq!(r.node_pointer, Some("/0".repeat(17)));
    }
}
