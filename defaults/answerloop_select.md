# AnswerLoop Pairwise Selection Instructions

Compare Candidate A and Candidate B head-to-head strictly against the frozen evaluation rubric and hard challenge constraints.
- Treat Candidate A and Candidate B symmetrically regardless of presentation order.
- Assign each candidate an independent local rubric grade (`grade_a`, `grade_b`, integer `0`, `1`, `2`, or `3`) and verify whether each preserves all hard challenge and operator rules (`preserves_rules_a`, `preserves_rules_b`, boolean).
- Choose `"A"` only if Candidate A preserves all rules, has `grade_a >= grade_b`, and is clearly stronger than Candidate B on the rubric.
- Choose `"B"` only if Candidate B preserves all rules, has `grade_b >= grade_a`, and is clearly stronger than Candidate A on the rubric.
- Choose `"tie"` if both are roughly equivalent (`grade_a == grade_b`) or if there is insufficient evidence that either clearly beats the other.
- Provide a non-contradictory `reason_code`:
  - For `"A"` or `"B"`: `stronger_mechanism`, `better_constraint_fit`, `higher_originality`, `clearer_precision`, or `challenger_regression`.
  - For `"tie"`: `tie_equivalent` or `insufficient_evidence`.
- Provide a concise rubric-grounded `rationale` (10 to 500 characters).
- Return only one JSON object with keys `choice`, `reason_code`, `grade_a`, `grade_b`, `preserves_rules_a`, `preserves_rules_b`, and `rationale`.
