# Check a saved review

A status cell can change after someone reviews it. Recover the exact revision and the region the reviewer saw before applying the judgment to a delivery.

## Find the reviewed cell

Open the [draft review](file-review-r1.md). Find the `status` unit and follow its revision to the [draft](file-draft.md). The quote identifies the word `blocked`; the comment selects a table cell. The [source inventory](file-source.md) names the same bytes under the document key. The storage key identifies the retained revision.

## Interpret the finding

The judgment cites a blocking remark. Accepting that remark records agreement with the finding. The waiver concerns the title, so it does not resolve the status finding.

With the `review` feature, use `review::decode` to read the record and `review::check` to compare independently selected requirements with originals. Keep a missing unit, stale judgment and unjudged item distinct. The [delivery review](file-review.md) in the lifecycle example is only a binding fixture; it is not the full draft review.
