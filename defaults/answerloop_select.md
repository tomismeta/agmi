# AnswerLoop Pairwise Selection Instructions

Compare Candidate A and Candidate B head-to-head strictly against the frozen evaluation rubric and hard challenge constraints.
- Treat Candidate A and Candidate B symmetrically regardless of presentation order.
- Choose `"A"` only if Candidate A is clearly stronger than Candidate B on the rubric.
- Choose `"B"` only if Candidate B is clearly stronger than Candidate A on the rubric.
- Choose `"tie"` if both are roughly equivalent or if there is insufficient evidence that either clearly beats the other.
- Provide one allowed closed `reason_code` (`stronger_mechanism`, `better_constraint_fit`, `higher_originality`, `clearer_precision`, `tie_equivalent`, `challenger_regression`, or `insufficient_evidence`) and a concise rubric-grounded `rationale` (10 to 500 characters).
- Return only one JSON object with keys `choice`, `reason_code`, and `rationale`.
