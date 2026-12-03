//! serde round-trip tests: one per public wire type, plus wire-shape checks
//! for the documented protocol examples.

use super::*;
use serde_json::json;
use std::fmt::Debug;

/// Serializes, deserializes and checks equality; returns the JSON.
fn rt<T: Serialize + DeserializeOwned + PartialEq + Debug>(v: &T) -> Value {
    let text = serde_json::to_string(v).unwrap();
    assert!(!text.contains('\n'), "messages must fit on one line");
    let back: T = serde_json::from_str(&text).unwrap();
    assert_eq!(&back, v, "round trip changed the value: {text}");
    serde_json::from_str(&text).unwrap()
}

fn pid(n: i32) -> ProcId {
    ProcId::new(n, 1000 + n as u64)
}

fn brief(n: i32) -> ProcBrief {
    ProcBrief {
        id: pid(n),
        name: format!("p{n}"),
        uid: 1000,
        user: "alice".into(),
        rss: 4096,
    }
}

fn info(n: i32) -> ProcInfo {
    ProcInfo {
        id: pid(n),
        ppid: 1,
        pgrp: n,
        session: n,
        uid: 1000,
        user: "alice".into(),
        comm: "evil) (name".into(),
        name: "evil) (name".into(),
        cmdline: "/usr/bin/evil --flag".into(),
        state: 'S',
        nice: -5,
        priority: 15,
        num_threads: 4,
        cpu_pct: 12.5,
        rss: 1 << 20,
        vms: 1 << 30,
        io_read_bps: Some(1024.0),
        io_write_bps: None,
        fd_count: Some(12),
        cgroup: Some("/user.slice/app.scope".into()),
        unit: Some("app.scope".into()),
        started_at_ms: 1_700_000_000_000,
        is_kernel_thread: false,
        protected: None,
    }
}

fn snapshot() -> Snapshot {
    let mut p2 = info(2);
    p2.protected = Some(ProtectedReason::KernelThread);
    p2.is_kernel_thread = true;
    Snapshot {
        ts_ms: 1_700_000_000_123,
        cpu_count: 16,
        mem_total: 16 << 30,
        mem_available: 8 << 30,
        cpu_busy_pct: 3.25,
        procs: vec![info(1), p2],
    }
}

fn all_actions() -> Vec<Action> {
    vec![
        Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: Some(5000),
        },
        Action::Signal {
            signal: Signal::Kill,
            escalate_after_ms: None,
        },
        Action::Renice { nice: 10 },
        Action::Ionice {
            class: IoClass::BestEffort,
            level: 7,
        },
        Action::Affinity { cpus: vec![0, 2] },
        Action::Freeze {
            thaw_after_ms: Some(60_000),
        },
        Action::Freeze {
            thaw_after_ms: None,
        },
        Action::Thaw,
        Action::KillTree {
            signal: Signal::Term,
        },
    ]
}

fn token() -> UndoToken {
    UndoToken {
        id: "u-1".into(),
        target: pid(5),
        restore: UndoAction::Renice { nice: 0 },
        audit_id: 9,
        expires_at_ms: Some(1),
    }
}

fn audit() -> AuditEntry {
    AuditEntry {
        id: 3,
        ts_ms: 4,
        actor: Actor {
            uid: 1000,
            name: "alice".into(),
            via: Via::Rule("browser memory hog".into()),
        },
        action: Action::Renice { nice: 10 },
        target: brief(7),
        result: AuditResult::Ok {
            outcome: ActionOutcome::Applied,
        },
        dry_run: false,
        undo_of: Some(2),
    }
}

#[test]
fn proc_id_wire_shape() {
    assert_eq!(rt(&pid(1234)), json!({"pid":1234,"start_time":2234}));
}

#[test]
fn request_matches_plan_example() {
    let line = r#"{"v":1,"id":7,"method":"action.run","params":{"target":{"pid":1234,"start_time":987654},"action":{"kind":"signal","signal":"TERM","escalate_after_ms":5000}}}"#;
    let req: Request = serde_json::from_str(line).unwrap();
    rt(&req);
    let call = Call::from_request(&req).unwrap();
    let Call::ActionRun(p) = &call else {
        panic!("wrong call {call:?}")
    };
    assert_eq!(p.target, ProcId::new(1234, 987_654));
    assert!(!p.force_protected && !p.dry_run);
    assert_eq!(
        p.action,
        Action::Signal {
            signal: Signal::Term,
            escalate_after_ms: Some(5000)
        }
    );
    let back = call.into_request(7).unwrap();
    assert_eq!(back.method, "action.run");
    assert_eq!(back.id, 7);
}

#[test]
fn every_call_round_trips_through_a_request() {
    let calls = vec![
        Call::Hello(HelloParams {
            client: "jabz-cli/0.1".into(),
        }),
        Call::SnapshotGet,
        Call::Subscribe(SubscribeParams {
            topics: vec![Topic::Snapshot, Topic::Events],
            interval_ms: Some(500),
        }),
        Call::ProcessDetail(TargetParams { target: pid(1) }),
        Call::ProcessHistory(HistoryParams {
            target: pid(1),
            range_s: 600,
        }),
        Call::ActionPreview(PreviewParams {
            target: pid(1),
            action: Action::Thaw,
            force_protected: true,
        }),
        Call::ActionRun(RunParams {
            target: pid(1),
            action: Action::Renice { nice: 3 },
            force_protected: false,
            dry_run: true,
        }),
        Call::ActionUndo(UndoParams {
            undo_token: token(),
        }),
        Call::ActionUndoList,
        Call::RulesList,
        Call::RulesGet(RuleNameParams { name: "r".into() }),
        Call::RulesPut(RulePutParams {
            toml: "[[rule]]".into(),
        }),
        Call::RulesDelete(RuleNameParams { name: "r".into() }),
        Call::RulesEnable(RuleEnableParams {
            name: "r".into(),
            enabled: false,
        }),
        Call::RulesBacktest(BacktestParams {
            rule: RuleRef::Inline("[[rule]]".into()),
            range_s: 3600,
        }),
        Call::AuditQuery(AuditQueryParams::default()),
    ];
    for (i, call) in calls.into_iter().enumerate() {
        let req = call.clone().into_request(i as u64).unwrap();
        let wire = rt(&req);
        assert_eq!(wire["v"], 1);
        let parsed: Request = serde_json::from_value(wire).unwrap();
        assert_eq!(Call::from_request(&parsed).unwrap(), call);
    }
}

#[test]
fn methods_without_params_accept_missing_or_empty_params() {
    for line in [
        r#"{"v":1,"id":1,"method":"snapshot.get"}"#,
        r#"{"v":1,"id":1,"method":"snapshot.get","params":{}}"#,
        r#"{"v":1,"id":1,"method":"audit.query"}"#,
    ] {
        let req: Request = serde_json::from_str(line).unwrap();
        Call::from_request(&req).unwrap();
    }
}

#[test]
fn bad_requests_produce_typed_errors() {
    let req = |s: &str| serde_json::from_str::<Request>(s).unwrap();
    let e = Call::from_request(&req(r#"{"v":2,"id":1,"method":"hello"}"#)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedVersion);
    let e = Call::from_request(&req(r#"{"v":1,"id":1,"method":"nope"}"#)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnknownMethod);
    let e = Call::from_request(&req(r#"{"v":1,"id":1,"method":"action.run","params":{}}"#))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidParams);
    let e = Call::from_request(&req(
        r#"{"v":1,"id":1,"method":"action.run","params":{"target":{"pid":1,"start_time":1},"action":{"kind":"explode"}}}"#,
    ))
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidParams);
}

#[test]
fn response_ok_and_error() {
    let ok = Response::ok(7, &OkResult { ok: true }).unwrap();
    assert_eq!(rt(&ok), json!({"v":1,"id":7,"result":{"ok":true}}));
    assert_eq!(ok.into_result::<OkResult>().unwrap(), OkResult { ok: true });

    let err = Response::err(
        7,
        RpcError::new(ErrorCode::Protected, "PID 1 is protected (init)")
            .with_data(json!({"reason":"init"})),
    );
    assert_eq!(
        rt(&err),
        json!({"v":1,"id":7,"error":{"code":"protected","message":"PID 1 is protected (init)","data":{"reason":"init"}}})
    );
    assert_eq!(
        err.into_result::<OkResult>().unwrap_err().code,
        ErrorCode::Protected
    );
}

#[test]
fn every_error_code_round_trips() {
    for code in [
        ErrorCode::BadRequest,
        ErrorCode::UnsupportedVersion,
        ErrorCode::UnknownMethod,
        ErrorCode::InvalidParams,
        ErrorCode::Gone,
        ErrorCode::Protected,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::Failed,
        ErrorCode::Internal,
        ErrorCode::Unimplemented,
        ErrorCode::Busy,
    ] {
        assert_eq!(rt(&code), json!(code.as_str()));
        rt(&RpcError::new(code, "m"));
    }
}

#[test]
fn core_errors_map_to_codes() {
    assert_eq!(RpcError::from(crate::Error::Gone).code, ErrorCode::Gone);
    assert_eq!(
        RpcError::from(crate::Error::PermissionDenied).code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        RpcError::from(crate::Error::InvalidArgument("x".into())).code,
        ErrorCode::InvalidParams
    );
}

#[test]
fn snapshot_event_wire_shape() {
    let ev = Event::new(EventBody::Snapshot(snapshot()));
    let wire = rt(&ev);
    assert_eq!(wire["v"], 1);
    assert_eq!(wire["event"], "snapshot");
    assert_eq!(wire["data"]["procs"][0]["state"], "S");
    assert_eq!(wire["data"]["procs"][0]["comm"], "evil) (name");
    assert!(wire["data"]["procs"][0].get("protected").is_none());
    assert_eq!(wire["data"]["procs"][1]["protected"], "kernel_thread");
}

#[test]
fn every_event_kind_round_trips() {
    let bodies = vec![
        EventBody::Snapshot(snapshot()),
        EventBody::Audit(audit()),
        EventBody::RuleFiring(RuleFiring {
            rule: "r".into(),
            ts_ms: 1,
            proc: brief(3),
            action: Some(Action::Renice { nice: 10 }),
            dry_run: true,
            step: 1,
            undo: false,
            reason: "rss 3GiB > 2GiB for 30s".into(),
            message: None,
            audit_id: Some(9),
            error: None,
        }),
        EventBody::RuleFiring(RuleFiring {
            rule: "r".into(),
            ts_ms: 2,
            proc: brief(3),
            action: None,
            dry_run: false,
            step: 0,
            undo: false,
            reason: String::new(),
            message: Some("hot".into()),
            audit_id: None,
            error: Some(RpcError::new(ErrorCode::Gone, "gone")),
        }),
        EventBody::Alert(Alert {
            ts_ms: 1,
            level: AlertLevel::Warning,
            message: "hot".into(),
            proc: Some(brief(3)),
            rule: Some("r".into()),
        }),
        EventBody::Alert(Alert {
            ts_ms: 1,
            level: AlertLevel::Info,
            message: "fyi".into(),
            proc: None,
            rule: None,
        }),
    ];
    for b in bodies {
        let ev = Event::new(b);
        rt(&ev);
        // Clients decode lines as ServerMessage.
        let line = serde_json::to_string(&ev).unwrap();
        assert_eq!(
            serde_json::from_str::<ServerMessage>(&line).unwrap(),
            ServerMessage::Event(ev)
        );
    }
}

#[test]
fn server_message_distinguishes_replies() {
    let resp = Response::ok(3, &OkResult { ok: true }).unwrap();
    let line = serde_json::to_string(&resp).unwrap();
    assert_eq!(
        serde_json::from_str::<ServerMessage>(&line).unwrap(),
        ServerMessage::Response(resp.clone())
    );
    rt(&ServerMessage::Response(resp));
}

#[test]
fn proc_info_and_snapshot_round_trip() {
    rt(&info(1));
    rt(&snapshot());
    rt(&Snapshot::default());
    rt(&brief(1));
    rt(&Sample {
        ts_ms: 1,
        cpu_pct: 99.5,
        rss: 2,
    });
}

#[test]
fn every_action_round_trips() {
    for a in all_actions() {
        rt(&a);
    }
    assert_eq!(
        rt(&Action::KillTree {
            signal: Signal::Kill
        }),
        json!({"kind":"kill_tree","signal":"KILL"})
    );
    assert_eq!(
        rt(&Action::Ionice {
            class: IoClass::Idle,
            level: 0
        }),
        json!({"kind":"ionice","class":"idle","level":0})
    );
    let freeze: Action = serde_json::from_str(r#"{"kind":"freeze"}"#).unwrap();
    assert_eq!(
        freeze,
        Action::Freeze {
            thaw_after_ms: None
        }
    );
}

#[test]
fn action_classification() {
    for a in all_actions() {
        let destructive = matches!(
            a,
            Action::Signal {
                signal: Signal::Term | Signal::Kill,
                ..
            } | Action::KillTree { .. }
        );
        assert_eq!(a.is_destructive(), destructive, "{a:?}");
        assert_eq!(a.is_reversible(), !destructive);
        assert!(!a.kind().is_empty());
    }
}

#[test]
fn signals_round_trip_and_parse() {
    for s in Signal::ALL {
        assert_eq!(rt(&s), json!(s.name()));
        assert_eq!(s.name().parse::<Signal>().unwrap(), s);
        assert_eq!(format!("SIG{}", s.name()).parse::<Signal>().unwrap(), s);
        assert_eq!(s.as_raw().to_string().parse::<Signal>().unwrap(), s);
    }
    assert_eq!("term".parse::<Signal>().unwrap(), Signal::Term);
    assert!("SEGV".parse::<Signal>().is_err());
    assert!("11".parse::<Signal>().is_err());
    assert_eq!(Signal::Term.to_string(), "SIGTERM");
}

#[test]
fn io_classes_round_trip() {
    for c in [
        IoClass::None,
        IoClass::Realtime,
        IoClass::BestEffort,
        IoClass::Idle,
    ] {
        rt(&c);
    }
    assert_eq!(rt(&IoClass::BestEffort), json!("best_effort"));
}

#[test]
fn undo_types_round_trip() {
    for u in [
        UndoAction::Renice { nice: 0 },
        UndoAction::Ionice {
            class: IoClass::None,
            level: 0,
        },
        UndoAction::Affinity { cpus: vec![0, 1] },
        UndoAction::Thaw,
    ] {
        rt(&u);
        assert!(u.to_action().is_reversible());
    }
    rt(&token());
}

#[test]
fn outcomes_and_results_round_trip() {
    let outcomes = vec![
        ActionOutcome::Delivered,
        ActionOutcome::Exited { after_ms: 10 },
        ActionOutcome::Escalated {
            after_ms: 5000,
            exited: true,
        },
        ActionOutcome::Applied,
        ActionOutcome::Frozen { thaw_at_ms: 9 },
        ActionOutcome::TreeSignaled {
            signaled: 3,
            gone: 1,
        },
        ActionOutcome::DryRun,
    ];
    for o in outcomes {
        rt(&o);
        rt(&ActionResult {
            audit_id: 1,
            outcome: o.clone(),
            undo: Some(token()),
        });
        rt(&ActionResult {
            audit_id: 1,
            outcome: o,
            undo: None,
        });
    }
}

#[test]
fn impact_round_trips() {
    let mut impact = Impact {
        targets: vec![brief(1)],
        orphans: vec![brief(2), brief(3)],
        protected: vec![ProtectedHit {
            proc: brief(1),
            reason: ProtectedReason::Init,
        }],
        service_restart: Some("ssh.service".into()),
        mem_freed: 4096,
        reversible: false,
        allowed: false,
        refusal: Some(RpcError::new(ErrorCode::Protected, "init")),
        warnings: vec!["cannot be undone".into()],
    };
    rt(&impact);
    impact.refusal = None;
    rt(&impact);
}

#[test]
fn protected_reasons_round_trip() {
    for r in [
        ProtectedReason::Init,
        ProtectedReason::KernelThread,
        ProtectedReason::Jabzd,
        ProtectedReason::JabzdAncestor,
        ProtectedReason::SessionLeader,
        ProtectedReason::DisplayServer,
        ProtectedReason::UserManager,
        ProtectedReason::MessageBus,
        ProtectedReason::SshDaemon,
        ProtectedReason::SystemDaemon,
        ProtectedReason::Config,
    ] {
        rt(&r);
        assert!(!r.to_string().is_empty());
        rt(&ProtectedHit {
            proc: brief(1),
            reason: r,
        });
    }
}

#[test]
fn via_is_a_plain_string() {
    for (via, text) in [
        (Via::Cli, "cli"),
        (Via::Gui, "gui"),
        (Via::Rule("hog".into()), "rule:hog"),
        (Via::Other("script".into()), "script"),
    ] {
        assert_eq!(rt(&via), json!(text));
    }
}

#[test]
fn audit_types_round_trip() {
    rt(&audit());
    let mut refused = audit();
    refused.result = AuditResult::Refused {
        error: RpcError::new(ErrorCode::Forbidden, "not yours"),
    };
    refused.undo_of = None;
    let wire = rt(&refused);
    assert_eq!(wire["result"]["status"], "refused");
    let mut failed = audit();
    failed.result = AuditResult::Failed {
        error: RpcError::new(ErrorCode::Gone, "gone"),
    };
    failed.dry_run = true;
    rt(&failed);
    rt(&audit().actor);
}

#[test]
fn method_param_and_result_types_round_trip() {
    rt(&HelloParams { client: "x".into() });
    for mode in [Mode::System, Mode::User] {
        rt(&HelloResult {
            server_version: "0.1.0".into(),
            protocol: 1,
            uid: 1000,
            is_admin: false,
            mode,
        });
    }
    rt(&SubscribeParams {
        topics: vec![Topic::Events],
        interval_ms: None,
    });
    rt(&OkResult { ok: true });
    rt(&TargetParams { target: pid(1) });
    rt(&ProcessDetail {
        info: info(1),
        cmdline: vec!["/usr/bin/evil".into(), "--flag".into()],
        environ_count: Some(30),
        fds: None,
        cgroup: Some("/".into()),
        unit: None,
        children: vec![pid(2)],
        history: vec![Sample {
            ts_ms: 1,
            cpu_pct: 0.0,
            rss: 0,
        }],
    });
    rt(&HistoryParams {
        target: pid(1),
        range_s: 60,
    });
    rt(&PreviewParams {
        target: pid(1),
        action: Action::Thaw,
        force_protected: false,
    });
    rt(&RunParams {
        target: pid(1),
        action: Action::Thaw,
        force_protected: true,
        dry_run: true,
    });
    rt(&UndoParams {
        undo_token: token(),
    });
    rt(&RuleNameParams { name: "r".into() });
    rt(&RulePutParams { toml: "x".into() });
    rt(&RuleEnableParams {
        name: "r".into(),
        enabled: true,
    });
    rt(&RuleRef::Name("r".into()));
    rt(&BacktestParams {
        rule: RuleRef::Name("r".into()),
        range_s: 1,
    });
    rt(&BacktestResult {
        firings: vec![BacktestFiring {
            ts_ms: 1,
            proc: brief(1),
            action: None,
            rule: "r".into(),
            step: 0,
            undo: false,
            reason: "x".into(),
        }],
        evaluated_samples: 10,
        rules: vec!["r".into()],
        from_ms: 1,
        to_ms: 2,
        processes: 3,
        coverage_note: "note".into(),
    });
    rt(&rule_summary());
    rt(&RuleDetail {
        summary: rule_summary(),
        spec: Some(rule_spec()),
        toml: "[[rule]]".into(),
        targets: vec![RuleTarget {
            proc: brief(1),
            phase: RulePhase::Clearing,
            since_ms: 5,
            steps_fired: 2,
        }],
    });
    rt(&RulePutResult {
        ok: true,
        rules: vec![rule_summary()],
        warnings: vec![RuleIssue {
            line: Some(3),
            column: Some(1),
            rule: Some("r".into()),
            field: Some("actions[1]".into()),
            message: "m".into(),
        }],
    });
    rt(&rule_spec());
    rt(&AuditQueryParams {
        since_ms: Some(1),
        limit: Some(50),
        actor: Some("alice".into()),
    });
}

fn rule_summary() -> RuleSummary {
    RuleSummary {
        name: "r".into(),
        enabled: true,
        dry_run: false,
        system: true,
        description: Some("d".into()),
        summary: "rss > 2GiB for 30s".into(),
        file: Some("/etc/jabz/rules.d/r.toml".into()),
        active: 1,
        fired: 4,
        last_fired_ms: Some(7),
        error: None,
    }
}

fn rule_spec() -> RuleSpec {
    RuleSpec {
        name: "r".into(),
        description: None,
        enabled: true,
        dry_run: true,
        matcher: RuleMatch {
            name: Some("firefox|chrome".into()),
            user: Some("*".into()),
            unit: None,
            cgroup: None,
            exclude_protected: true,
        },
        when: RuleWhen {
            combine: Combine::Any,
            conditions: vec![RuleCondition {
                metric: Metric::Rss,
                op: CompareOp::Gt,
                value: 2147483648.0,
            }],
            for_ms: 30_000,
            clear_for_ms: 30_000,
        },
        cooldown_ms: 300_000,
        steps: vec![
            RuleStep {
                after_ms: 0,
                action: None,
                message: Some("hi".into()),
            },
            RuleStep {
                after_ms: 60_000,
                action: Some(Action::Freeze {
                    thaw_after_ms: Some(120_000),
                }),
                message: None,
            },
        ],
        undo_when_clear: true,
    }
}

#[test]
fn rule_spec_wire_shape() {
    let wire = rt(&rule_spec());
    assert_eq!(wire["match"]["name"], "firefox|chrome");
    assert_eq!(wire["when"]["conditions"][0]["op"], ">");
    assert_eq!(wire["when"]["conditions"][0]["metric"], "rss");
    assert_eq!(wire["when"]["combine"], "any");
    assert_eq!(wire["steps"][1]["action"]["kind"], "freeze");
    let r = rt(&RuleRef::Inline("x".into()));
    assert_eq!(r, json!({"inline": "x"}));
    for m in Metric::ALL {
        assert_eq!(serde_json::to_value(m).unwrap(), json!(m.as_str()));
    }
    for op in [
        CompareOp::Gt,
        CompareOp::Ge,
        CompareOp::Lt,
        CompareOp::Le,
        CompareOp::Eq,
        CompareOp::Ne,
    ] {
        assert_eq!(serde_json::to_value(op).unwrap(), json!(op.as_str()));
    }
    // Older payloads (pre-M4 shape) still decode.
    let old: RuleFiring = serde_json::from_value(json!({
        "rule": "r", "ts_ms": 1, "proc": serde_json::to_value(brief(1)).unwrap(),
        "action": null, "dry_run": false
    }))
    .unwrap();
    assert_eq!(old.step, 0);
    let ok: OkResult = serde_json::from_value(
        serde_json::to_value(RulePutResult {
            ok: true,
            rules: vec![],
            warnings: vec![],
        })
        .unwrap(),
    )
    .unwrap();
    assert!(ok.ok);
}
