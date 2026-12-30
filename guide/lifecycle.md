# Trace a decision

A delivery decision depends on the plan's baseline, the selected run and the delivered snapshot. Resolve each reference in its own view. A later run at the same key cannot replace the output selected for review.

## Keep the three views distinct

The baseline fixes the plan and its inputs. An attempt records what one run consumed and produced. The delivery view holds the snapshot, review and decision. When a run overwrites an input, supply the original in the separate `AttemptInputs` view.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "lifecycle-views",
  "title": "Evidence and release authority",
  "description": "The technical decision and the owner's answer have different sources.",
  "root": "views",
  "interactive": false,
  "views": [{
    "id": "views",
    "title": "Baseline, attempt, and delivery",
    "description": "A release answer needs an owner and a specific candidate. An ADD handoff carries evidence for examination.",
    "layout": {"kind": "architecture", "direction": "down"},
    "size": "fit",
    "nodes": [
      {"id": "plan", "label": "Plan (baseline)"},
      {"id": "run", "label": "Run (attempt)"},
      {"id": "review", "label": "Review (delivery)"},
      {"id": "bundle", "label": "AddBundle"},
      {"id": "decision", "label": "Decision (delivery)", "focal": true},
      {"id": "examine", "label": "Offline examination"},
      {"id": "owner", "label": "Release owner"},
      {"id": "answer", "label": "ReleaseAuthorization", "focal": true}
    ],
    "edges": [
      {"id": "basis", "from": "plan", "to": "run"},
      {"id": "subject", "from": "run", "to": "review"},
      {"id": "result", "from": "run", "to": "decision"},
      {"id": "judgment", "from": "review", "to": "decision"},
      {"id": "handoff", "from": "review", "to": "bundle"},
      {"id": "offline", "from": "bundle", "to": "examine"},
      {"id": "scope", "from": "decision", "to": "answer"},
      {"id": "authority", "from": "owner", "to": "answer"}
    ]
  }]
}
```

## Inspect the selected run

Start at the [decision](file-decision.md) and follow `results` to the runs it cites. Read the bound output to determine the outcome of each completed run.

```regen-include
decision
```

## Recover the plan

The [verification run](file-run.md) binds the [plan](file-plan.md). Compare its `context` with the [release profile](file-profile.md), then follow `predecessor` to the [earlier revision](file-plan-r1.md). Read the risk class from each original. The profile supplies defaults; the plan records what applied to this work.

The [critic verdict](file-critic-verdict.md) cites the [critic run](file-critic-run.md) and the plan. Follow the run's output to the [answer](file-answer.md). The [implementation run](file-implementation.md) refers to the verdict in `dispatch_basis`.

## Compare the views

1. In the [implementation inputs](file-implementation-inputs.md), find the digest for `repo/src/lib.rs`. Compare it with the implementation output at the same key.
2. In the [verification inputs](file-inputs.md), identify which revision the tool received. Compare it with the subject of the [report](file-report.md) and [delivery review](file-review.md).
3. Follow the decision's [snapshot](file-snapshot.md). Check that its report binding agrees with the run's output.

The [baseline source](file-baseline-lib.md) contains the single byte `A`. The implementation writes `B` to the same key. The verification run, review and snapshot all bind that [delivered source](file-delivery-lib.md).

## Trace an assurance-driven design handoff

Open the [ADD bundle](file-add-bundle.md) and compare the evidence under `CX-ADD-CHALLENGE` and `CX-ADD-GRAPH-IMPACT` with the [case](file-add-assurance-case.md) and [graph](file-repo-graph.md) at the top level. The graph binds the same [manifest](file-add-cargo.md) and [source](file-add-src-lib.md) as the graph-impact gate. Including the [guidelines lock](file-add-critx-guidelines.md), the bundle's seven references identify five originals. See [Assurance-driven design](assurance-driven-design.md) for the full loop.

1. In Workflow, bind the guidelines lock, assurance case or set, and repository graph. Include the ReGen transformation records and reviews used for this revision. Preserve each original in the handoff inventory.
2. Select [`critx_protocol::add::AddBundle`](file-add-rs.md) explicitly to decode `critx.add-bundle/2`. Its `all_bindings()` method returns one entry per key and refuses a conflicting length, SHA-256 digest or role format for that key.
3. In CERT, compare every entry with the immutable bytes in the selected view. Check the expected policy and the cited records offline, without rerunning Workflow or ReGen. A matching inventory identifies the evidence you can now examine.

Recompute coverage from the graph and any bound overlay. A missing annotation target or changed binding rules out a passing graph-impact gate. An unresolved challenge likewise rules out a passing challenge gate. Follow [the assurance argument](assurance.md) to see how the reader handles these contradictions.

## Distinguish the decision from permission

The [single-step answer](file-release-authorization.md), [batch answer](file-multi-step-allow.md) and [denial](file-row-deny.md) cite the same [decision](file-decision.md) and [candidate](file-candidate.md). Compare `members` in the two example answers for sheet 7. The batch answer allows both `stage` and `deliver`, while the denial covers only `deliver`. Both bind the [release description](file-description.md) in the plan and the [lab environment](file-lab.md) in delivery.
