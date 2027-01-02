# Check a saved review

A status cell can change after someone reviews it. Recover the exact revision and the region the reviewer saw before applying the judgment to a delivery.

## Find the reviewed cell

Open the [draft review](file-review-r1.md). Find the `status` unit and follow its revision to the [draft](file-draft.md). The quote identifies the word `blocked`; the comment selects a table cell. The [source inventory](file-source.md) names the same bytes under the document key. The storage key identifies the retained revision.

## Interpret the finding

The judgment cites a blocking remark. Accepting that remark records agreement with the finding. The waiver concerns the title, so it does not resolve the status finding.

With the `review` feature, use `review::decode` to read the record and `review::check` to compare independently selected requirements with originals. Keep a missing unit, stale judgment and unjudged item distinct. The [delivery review](file-review.md) in the lifecycle example is only a binding fixture; it is not the full draft review.

## Representative review and reduction proposals

With `experimental.units` enabled, [packet review](file-packet-review-rs.md) groups items by class and role. The `admit_grouped_units` check requires disjoint support across all reviewed items. It follows influence in both directions and treats an occurrence and its elements as mutual support. Shared support makes the plan invalid for grouped review.

A clean direct review of a touched item can cover siblings with valid originals. The witness identifies the representative and its revision. A class floor requires individual reviews, and only distinct direct reviews count toward the sample minimum. A current finding or open remark from a pinned origin blocks coverage for the group, even on a fragment. [Closing a remark](file-check-rs.md) in a packet requires a pinned person. An edit used for closure must have reached the current revision.

The [proposal reader](file-reduction-proposal-rs.md) accepts [`critx.reduction-proposal/1`](file-reduction-proposal-schema.md) within [4 MiB](limits.md). It checks that each listed byte has exactly one owner. Groups that share support must identify an interaction and owner question for each affected pair. The examiner independently derives the population from both inventories and checks the evidence. A well-formed proposal can retain a failed import so the examiner can inspect the [contract violation](file-wire-kernel-morphism.md).

The objective digest binds goals, original bytes, ordered consumer and provider contracts, and policy. Owner questions and presentation choices guide human review without changing those obligations or granting acceptance. The [carry rule](file-wire-kernel-partition.md) requires an unchanged question digest, fresh evidence and no invalidation through either revision.
