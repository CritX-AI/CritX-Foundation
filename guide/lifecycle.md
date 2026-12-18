# Trace a decision

Which source did the verification tool check? Start at the [decision](file-decision.md) and follow `results` to the runs it cites. A completed run tells you that the tool finished. The result is in the output it names.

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

The tests construct both source bodies in memory. The [evidence gaps](gaps.md) show which comparisons you cannot make from these files alone. `validate` needs separate baseline, attempt and delivery views. Supply `AttemptInputs` as well when a run replaces its own input.

## Distinguish the decision from permission

A [single-step answer](file-release-authorization.md) cites a candidate and a decision. A [batch answer](file-multi-step-allow.md) lists individual steps, and a [denial](file-row-deny.md) selects one row. The batch fixtures refer to another version of the decision. Compare those references before treating files with the same name as a set.
