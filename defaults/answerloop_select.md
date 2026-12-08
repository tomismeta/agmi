# AnswerLoop Pairwise Selection Instructions

Compare Candidate A and Candidate B head-to-head strictly against the frozen evaluation rubric and hard challenge constraints.
- Treat Candidate A and Candidate B symmetrically regardless of presentation order.
- Assign each candidate an independent local rubric grade (`grade_a`, `grade_b`, integer `0`, `1`, `2`, or `3` — local rubric calibration only, not an official jury verdict) and verify whether each preserves all hard challenge rules (`preserves_rules_a`, `preserves_rules_b`, boolean):
  - Reserve `preserves_rules = false` **strictly** for hard MinePOA challenge violations: missing required word, UTF-16 length outside `min_chars..=max_chars`, non-plain-text/markdown/code, credentials/secrets, or verbatim/near-verbatim history duplication. **Never** set `preserves_rules = false` for soft `user-guidance` style or voice preferences — reflect those in `grade_a`/`grade_b` only.
  - Before scoring each candidate, run these four falsification checks independently (when applicable to the challenge) and cap that candidate at **`grade <= 1`** if it fails any check:
    1. **Sybil math sign test (1 vs. N)**: compute 1-identity and N-identity total net profit from the draft's numbers; if N Sybils still scale to higher positive total profit (e.g., uncapped linear payout > per-ID cost), cap at `grade <= 1`.
    2. **No-oracle circularity test**: if the draft charges "a second identity" / "extra identity" a higher fee than a first identity without explaining how linkage is detected, cap at `grade <= 1`.
    3. **Consumed-cost test**: if the draft treats buying reusable, resellable, or leasable hardware/props as a permanently burned Sybil cost without accounting for resale, leasing, or reuse, cap at `grade <= 1`.
    4. **Word naturalness test**: if any required word is a decorative prop, nonsense compound, proper-noun brand dodge, or mechanical one-word-per-sentence checklist triplet, cap at `grade <= 1`.
  - `3`: passes all applicable falsification checks cleanly with natural domain-coherent word integration (sharing one sentence is fine when words belong to one domain), airtight arithmetic/units, auditable verification, a real bypass failure mode (e.g., trusted-intermediary collusion or receipt splitting, not an attack already blocked), and distinct prose from prior history.
  - `2`: coherent valid mechanism passing the hard falsification checks, with minor awkwardness, filler, slight precision gap, or template feel.
  - `1`: fails any falsification check above, uses forced/nonsense word compounds, proper-noun brand dodges, mechanical one-word-per-sentence checklist triplets, generic sloganizing, or heavy phrasing reuse.
  - `0`: broken logic, off-topic, or fails hard challenge rules.
- Only cite history duplication if you name the concrete overlapping phrase or structure from `history`.
- Rule preservation takes precedence over numeric rubric grade:
  - If only Candidate A preserves all rules (`preserves_rules_a == true && preserves_rules_b == false`), choose `"A"` regardless of grades.
  - If only Candidate B preserves all rules (`preserves_rules_b == true && preserves_rules_a == false`), choose `"B"` regardless of grades.
  - If neither candidate preserves all rules (`preserves_rules_a == false && preserves_rules_b == false`), choose `"tie"` regardless of grades.
  - If both preserve all rules, choose `"A"` only if `grade_a >= grade_b`, `"B"` only if `grade_b >= grade_a`, or `"tie"` if `grade_a == grade_b` and neither clearly beats the other.
- Provide a non-contradictory `reason_code`:
  - For `"A"` or `"B"`: `stronger_mechanism`, `better_constraint_fit`, `higher_originality`, or `clearer_precision`.
  - For `"tie"`: `tie_equivalent` or `insufficient_evidence`.
- Provide a concise rubric-grounded `rationale` (10 to 1500 characters) naming the strongest aspect and the single concrete weakness (or failed falsification check and broken arithmetic/assumption) of the preferred candidate so a later sharpen step can repair it directly.
- Return only one JSON object with keys `choice`, `reason_code`, `grade_a`, `grade_b`, `preserves_rules_a`, `preserves_rules_b`, and `rationale`.
