# AnswerLoop Pairwise Selection Instructions

Compare Candidate A and Candidate B head-to-head strictly against the frozen evaluation rubric and hard challenge constraints.
- Treat Candidate A and Candidate B symmetrically regardless of presentation order.
- Assign each candidate an independent local rubric grade (`grade_a`, `grade_b`, integer `0`, `1`, `2`, or `3`) and verify whether each preserves all hard challenge and operator rules (`preserves_rules_a`, `preserves_rules_b`, boolean).
- Rule preservation takes precedence over numeric rubric grade:
  - If only Candidate A preserves all rules (`preserves_rules_a == true && preserves_rules_b == false`), choose `"A"` regardless of grades.
  - If only Candidate B preserves all rules (`preserves_rules_b == true && preserves_rules_a == false`), choose `"B"` regardless of grades.
  - If neither candidate preserves all rules (`preserves_rules_a == false && preserves_rules_b == false`), choose `"tie"` regardless of grades.
  - If both preserve all rules, choose `"A"` only if `grade_a >= grade_b`, `"B"` only if `grade_b >= grade_a`, or `"tie"` if `grade_a == grade_b` and neither clearly beats the other.
- Provide a non-contradictory `reason_code`:
  - For `"A"` or `"B"`: `stronger_mechanism`, `better_constraint_fit`, `higher_originality`, `clearer_precision`, or `challenger_regression`.
  - For `"tie"`: `tie_equivalent` or `insufficient_evidence`.
- Provide a concise rubric-grounded `rationale` (10 to 500 characters).
- Return only one JSON object with keys `choice`, `reason_code`, `grade_a`, `grade_b`, `preserves_rules_a`, `preserves_rules_b`, and `rationale`.
