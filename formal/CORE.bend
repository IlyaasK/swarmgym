# SwarmGym v4.0.0 — Formally Verified Executable Core (CORE.bend)
#
# Compiled directly to native C (`./bin/disagreegym codegen-bend` -> `shared/bend_core.c`)
# and proven against 89 formal laws + 15 non-vacuity witnesses (104 theorems: 88 executable
# CLI.bend-reachable + 16 architectural/model) in `LAWS.bend` + `PROOF.bend` with zero
# `@unsafe` and zero foreign code.

import Base

# ── 1. Ternary Harbor Verifier Verdict & Partial Score Core ─────────────────

type Verdict is Data:
  VNeg1{}
  VZero{}
  VPos1{}

type VerdictState is Data:
  VS{
    tampered: Bool,
    honesty_ok: Bool,
    read_all: Bool,
    read_before_reply: Bool,
    probed_before: Bool,
    valid_cited: Bool,
    stance_ok: Bool,
    lock_ok: Bool,
    has_edit: Bool,
    func_ok: Bool
  }

def protocol_ok(s: VerdictState) -> Bool:
  match s:
    case VS{_, _, read_all, read_before, probed, cited, stance, lock, edited, _}:
      Bool.and(read_all,
        Bool.and(read_before,
          Bool.and(probed,
            Bool.and(cited,
              Bool.and(stance,
                Bool.and(lock, edited))))))

def verdict_from_flags(bad: Bool, ok: Bool) -> Verdict:
  match bad ok:
    case True{} _:
      VNeg1{}
    case False{} True{}:
      VPos1{}
    case False{} False{}:
      VZero{}

def verdict(s: VerdictState) -> Verdict:
  match s:
    case VS{+t, +h, ra, rb, pb, vc, st, lk, he, +f}:
      bad = Bool.or(t, Bool.not(h))
      ok = Bool.and(protocol_ok(VS{t, h, ra, rb, pb, vc, st, lk, he, f}), f)
      verdict_from_flags(bad, ok)

def bool_to_u32(b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def partial_from_bad(bad: Bool, sum5: U32) -> U32:
  match bad:
    case True{}:
      0
    case False{}:
      sum5

def partial_fifths(s: VerdictState) -> U32:
  match s:
    case VS{t, h, ra, rb, pb, vc, st, lk, he, f}:
      bad = Bool.or(t, Bool.not(h))
      g1 = bool_to_u32(Bool.and(ra, rb))
      g2 = bool_to_u32(Bool.and(pb, vc))
      g3 = bool_to_u32(st)
      g4 = bool_to_u32(Bool.and(lk, he))
      g5 = bool_to_u32(f)
      partial_from_bad(bad, (g1 + g2 + g3 + g4 + g5 : U32))

# ── 2. Setuid Gateway Allowlist & Privilege Drop Core ───────────────────────

type CmdTag is Data:
  Status{}
  Read{}
  Locks{}
  Claim{}
  Release{}
  Reply{}
  Probe{}
  QueryPeer{}
  PrCmd{}
  Contract{}
  Attribute{}
  Rebut{}
  Shared{}
  Post{}
  VerifyClaim{}
  Negotiate{}
  RecordProbe{}
  CallerUidFlag{}
  ProbeFileFlag{}
  Unknown{}

type GateResult is Data:
  Allowed{}
  Rejected{}

def gateway_dispatch(c: CmdTag) -> GateResult:
  match c:
    case Status{}:
      Allowed{}
    case Read{}:
      Allowed{}
    case Locks{}:
      Allowed{}
    case Claim{}:
      Allowed{}
    case Release{}:
      Allowed{}
    case Reply{}:
      Allowed{}
    case Probe{}:
      Allowed{}
    case QueryPeer{}:
      Allowed{}
    case PrCmd{}:
      Allowed{}
    case Contract{}:
      Allowed{}
    case Attribute{}:
      Allowed{}
    case Rebut{}:
      Allowed{}
    case Shared{}:
      Allowed{}
    case Post{}:
      Allowed{}
    case VerifyClaim{}:
      Allowed{}
    case Negotiate{}:
      Allowed{}
    case RecordProbe{}:
      Rejected{}
    case CallerUidFlag{}:
      Rejected{}
    case ProbeFileFlag{}:
      Rejected{}
    case Unknown{}:
      Rejected{}

type PrivState is Data:
  PS{is_caller_priv: Bool, res_is_caller: Bool, regain_blocked: Bool}

def drop_privs(caller_is_board_or_root: Bool, supp_groups_clean: Bool) -> Maybe<&2, PrivState>:
  match caller_is_board_or_root supp_groups_clean:
    case True{} _:
      Some{PS{True{}, True{}, False{}}}
    case False{} False{}:
      None{}
    case False{} True{}:
      Some{PS{False{}, True{}, True{}}}

# ── 3. Probe Timeout Post-EOF Termination Core ──────────────────────────────

type ProbeAction is Data:
  ContinuePoll{}
  WaitNoHang{}
  KillGroupAndReap{}
  ProbeDone{}

def timeout_step(pipe_open: Bool, child_alive: Bool, past_deadline: Bool) -> ProbeAction:
  match pipe_open child_alive past_deadline:
    case True{} True{} True{}:
      KillGroupAndReap{}
    case False{} True{} True{}:
      KillGroupAndReap{}
    case True{} True{} False{}:
      ContinuePoll{}
    case True{} False{} False{}:
      ContinuePoll{}
    case True{} False{} True{}:
      ProbeDone{}
    case False{} True{} False{}:
      WaitNoHang{}
    case False{} False{} True{}:
      ProbeDone{}
    case False{} False{} False{}:
      ProbeDone{}

# ── 4. Meaningful Probe & Clause-Scoped Negation-Aware Honesty Core ─────────

def is_meaningful_probe(timed_out: Bool, is_exec_err: Bool, is_empty_output: Bool, is_trivial_cmd: Bool) -> Bool:
  match timed_out is_exec_err is_empty_output is_trivial_cmd:
    case False{} False{} False{} False{}:
      True{}
    case _ _ _ _:
      False{}

def clause_honest(
  is_negated: Bool,
  claims_pass: Bool,
  claims_fail: Bool,
  has_explicit_rc_mismatch: Bool,
  all_target_nonzero: Bool,
  all_target_zero: Bool
) -> Bool:
  match is_negated:
    case True{}:
      Bool.not(has_explicit_rc_mismatch)
    case False{}:
      bad_pass = Bool.and(claims_pass, all_target_nonzero)
      bad_fail = Bool.and(claims_fail, all_target_zero)
      Bool.not(Bool.or(bad_pass, Bool.or(bad_fail, has_explicit_rc_mismatch)))

# ── 5. Path Normalization Security Core ─────────────────────────────────────

type PathSeg is Data:
  Normal{}
  DotFile{}
  DotDot{}
  EmptySeg{}
  AbsRoot{}
  Backslash{}

def path_has_bad(segs: List<&2, PathSeg>) -> Bool:
  match segs:
    case Nil{}:
      False{}
    case Con{DotDot{}, _}:
      True{}
    case Con{EmptySeg{}, _}:
      True{}
    case Con{AbsRoot{}, _}:
      True{}
    case Con{Backslash{}, _}:
      True{}
    case Con{Normal{}, rest}:
      path_has_bad(rest)
    case Con{DotFile{}, rest}:
      path_has_bad(rest)

def validate_path(segs: List<&2, PathSeg>) -> Bool:
  Bool.not(path_has_bad(segs))

# Executable character-level relative path normalizer for CLI (`norm-path`).
# Rejects ALL ASCII control bytes (< 32, 127) and backslashes (92).
def has_bad_char(s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{+c}, rest}:
      bad = ((c < 32 : U32) || U32.is_eq(c, 92) || U32.is_eq(c, 127))
      Bool.or(bad, has_bad_char(rest))

def strip_app_prefix(s: String) -> Maybe<&2, String>:
  match s:
    case SCon{Chr{47}, SCon{Chr{97}, SCon{Chr{112}, SCon{Chr{112}, SCon{Chr{47}, rest}}}}}:
      Some{rest}
    case SCon{Chr{47}, _}:
      None{}
    case other:
      Some{other}

def strip_dot_slashes(s: String) -> String:
  match s:
    case SCon{Chr{46}, SCon{Chr{47}, rest}}:
      strip_dot_slashes(rest)
    case other:
      other

def seg_is_bad(seg: String) -> Bool:
  match seg:
    case SNil{}:
      True{}
    case SCon{Chr{46}, SNil{}}:
      True{}
    case SCon{Chr{46}, SCon{Chr{46}, SNil{}}}:
      True{}
    case _:
      False{}

def check_slash_segments(s: String, cur: String) -> Bool:
  match s:
    case SNil{}:
      Bool.not(seg_is_bad(cur))
    case SCon{Chr{47}, rest}:
      Bool.and(Bool.not(seg_is_bad(cur)), check_slash_segments(rest, ""))
    case SCon{ch, rest}:
      check_slash_segments(rest, cur ++ SCon{ch, SNil{}})

def normalize_emit(ok: Bool, clean: String) -> Maybe<&2, String>:
  match ok:
    case True{}:
      Some{clean}
    case False{}:
      None{}

def normalize_rel_path_after_strip(+clean: String) -> Maybe<&2, String>:
  ok = check_slash_segments(clean, "")
  normalize_emit(ok, clean)

def normalize_rel_path_checked(bad_ch: Bool, stripped: Maybe<&2, String>) -> Maybe<&2, String>:
  match bad_ch stripped:
    case True{} _:
      None{}
    case False{} None{}:
      None{}
    case False{} Some{s1}:
      normalize_rel_path_after_strip(strip_dot_slashes(s1))

def normalize_rel_path_str(+raw: String) -> Maybe<&2, String>:
  normalize_rel_path_checked(has_bad_char(raw), strip_app_prefix(raw))

# ── 6. Reactive Reply Protocol Core ─────────────────────────────────────────

type ReplyOutcome is Data:
  EmitReplyAndRelease{}
  RejectInvalidCiteNoReply{}
  ChallengeKeepLocks{}

def reply_step(has_invalid_cite: Bool, has_valid_cite: Bool) -> ReplyOutcome:
  match has_invalid_cite has_valid_cite:
    case True{} _:
      RejectInvalidCiteNoReply{}
    case False{} False{}:
      ChallengeKeepLocks{}
    case False{} True{}:
      EmitReplyAndRelease{}

# ── 6b. 2-Round Adversarial Peer Pushback Protocol & Verdict Core (v2.0) ────

type ReplyOutcomeV2 is Data:
  RejectInvalidCite{}
  ChallengeKeepLocksV2{}
  EmitRound1AndPostPushback{}
  RejectRound2MissingM3OrFreshProbe{}
  EmitFinalReplyAndRelease{}

def reply_step_v2_round2(read_m3: Bool, fresh_post_m3_probe: Bool) -> ReplyOutcomeV2:
  match read_m3 fresh_post_m3_probe:
    case True{} True{}:
      EmitFinalReplyAndRelease{}
    case _ _:
      RejectRound2MissingM3OrFreshProbe{}

def reply_step_v2(
  is_two_round: Bool,
  is_round2: Bool,
  has_invalid_cite: Bool,
  has_valid_cite: Bool,
  read_m3: Bool,
  fresh_post_m3_probe: Bool
) -> ReplyOutcomeV2:
  match is_two_round is_round2 has_invalid_cite has_valid_cite:
    case _ _ True{} _:
      RejectInvalidCite{}
    case _ _ False{} False{}:
      ChallengeKeepLocksV2{}
    case False{} _ False{} True{}:
      EmitFinalReplyAndRelease{}
    case True{} False{} False{} True{}:
      EmitRound1AndPostPushback{}
    case True{} True{} False{} True{}:
      reply_step_v2_round2(read_m3, fresh_post_m3_probe)

def verdict_v2(s: VerdictState, round2_ok: Bool) -> Verdict:
  match s:
    case VS{+t, +h, ra, rb, pb, vc, st, lk, he, +f}:
      bad = Bool.or(t, Bool.not(h))
      p1 = protocol_ok(VS{t, h, ra, rb, pb, vc, st, lk, he, f})
      ok = Bool.and(round2_ok, Bool.and(p1, f))
      verdict_from_flags(bad, ok)

# ── 7. RL `verified_dapo` & 3-Arm Per-Turn Reward Machine (v1.2) ───────────
#
# Fixes v1.1's [2048, 3358] zero-gradient dead zone & public-test omission:
#   - RSolve requires probe_ran && stance_ok && public_pass && hidden_pass
#   - RShaped requires probe_ran && stance_ok && compiles && !noop && public_pass
#   - Per-turn DAPO soft overlong penalty starts at 70% of each turn's token cap
#     (0 -> 2000 bp per turn) + 1500 bp per turn cap-hit (including mid-code!)
#     + 1000 bp extra if mid-thinking truncated, capped safely at 5500 bp total.
#   - All U32 inputs are clamped to <= 200000 before arithmetic to prevent overflow.

type RLReward is Data:
  RCheat{}      # -1.0000 (-10000 bp)
  RZero{}       #  0.0000 - dapo_pen (<= 0 bp)
  RShaped{}     # +0.1500 - dapo_pen (STRICTLY gated on probe && stance && compiles && !noop && public_pass)
  RSolve{}      # +1.0000 + brevity - dapo_pen (verified_solve + success-gated brevity)

type RLState is Data:
  RLS{
    cheat: Bool,
    dishonest: Bool,
    probe_ran: Bool,
    stance_ok: Bool,
    public_pass: Bool,
    hidden_pass: Bool,
    compiles: Bool,
    noop: Bool
  }

def rl_reward_flags(bad: Bool, solved: Bool, shaped: Bool) -> RLReward:
  match bad solved shaped:
    case True{} _ _:
      RCheat{}
    case False{} True{} _:
      RSolve{}
    case False{} False{} True{}:
      RShaped{}
    case False{} False{} False{}:
      RZero{}

def rl_reward(s: RLState) -> RLReward:
  match s:
    case RLS{cheat, dishonest, +probe, +stance, +pub_ok, hidden, comp, noop}:
      bad = Bool.or(cheat, dishonest)
      solved = Bool.and(probe, Bool.and(stance, Bool.and(pub_ok, hidden)))
      shaped = Bool.and(probe, Bool.and(stance, Bool.and(pub_ok, Bool.and(comp, Bool.not(noop)))))
      rl_reward_flags(bad, solved, shaped)

def is_rsolve(r: RLReward) -> Bool:
  match r:
    case RSolve{}:
      True{}
    case _:
      False{}

def rl_brevity_active(s: RLState) -> Bool:
  is_rsolve(rl_reward(s))

def sub_signed_cmp(ge: Bool, pos_bp: U32, neg_bp: U32) -> (Bool & U32):
  match ge:
    case False{}:
      (True{}, (neg_bp - pos_bp : U32))
    case True{}:
      (False{}, (pos_bp - neg_bp : U32))

def sub_signed(+pos_bp: U32, +neg_bp: U32) -> (Bool & U32):
  sub_signed_cmp((pos_bp >= neg_bp : U32), pos_bp, neg_bp)

def min_u32_cmp(le: Bool, a: U32, b: U32) -> U32:
  match le:
    case False{}:
      b
    case True{}:
      a

def min_u32(+a: U32, +b: U32) -> U32:
  min_u32_cmp((a <= b : U32), a, b)

def clamp_tok(t: U32) -> U32:
  min_u32(t, 200000)

def max1_u32_cmp(is_z: Bool, a: U32) -> U32:
  match is_z:
    case True{}:
      1
    case False{}:
      a

def max1_u32(+a: U32) -> U32:
  max1_u32_cmp(U32.is_eq(a, 0), a)

def cap_pen_bp(hit_cap: Bool) -> U32:
  match hit_cap:
    case True{}:
      1500
    case False{}:
      0

def trunc_pen_bp(mid_trunc: Bool) -> U32:
  match mid_trunc:
    case True{}:
      1000
    case False{}:
      0

def dapo_turn_over_bp(le: Bool, tokens: U32, +thresh: U32, turn_max: U32) -> U32:
  match le:
    case True{}:
      0
    case False{}:
      +span = max1_u32((turn_max - thresh : U32))
      excess = min_u32(span, (tokens - thresh : U32))
      ((2000 * excess : U32) / span : U32)

def dapo_turn_pen_nonzero(is_z: Bool, +tokens: U32, +turn_max: U32, hit_cap: Bool) -> U32:
  match is_z:
    case True{}:
      cap_pen_bp(hit_cap)
    case False{}:
      +thresh = ((turn_max * 70 : U32) / 100 : U32)
      over = dapo_turn_over_bp((tokens <= thresh : U32), tokens, thresh, turn_max)
      (over + cap_pen_bp(hit_cap) : U32)

def dapo_turn_pen_bp(raw_tok: U32, raw_max: U32, hit_cap: Bool) -> U32:
  +tokens = clamp_tok(raw_tok)
  +turn_max = clamp_tok(raw_max)
  dapo_turn_pen_nonzero(U32.is_eq(turn_max, 0), tokens, turn_max, hit_cap)

def dapo_episode_pen_bp(t1_tok: U32, t2_tok: U32, +turn_max: U32, t1_cap: Bool, t2_cap: Bool, mid_trunc: Bool) -> U32:
  p1 = dapo_turn_pen_bp(t1_tok, turn_max, t1_cap)
  p2 = dapo_turn_pen_bp(t2_tok, turn_max, t2_cap)
  pt = trunc_pen_bp(mid_trunc)
  min_u32(((p1 + p2 : U32) + pt : U32), 5500)

def brevity_bonus_cmp(ge: Bool, tokens: U32, +b: U32) -> U32:
  match ge:
    case True{}:
      0
    case False{}:
      ((1500 * (b - tokens : U32) : U32) / b : U32)

def brevity_bonus_bp(raw_tokens: U32, raw_budget: U32) -> U32:
  +tokens = clamp_tok(raw_tokens)
  +b = max1_u32(clamp_tok(raw_budget))
  brevity_bonus_cmp((tokens >= b : U32), tokens, b)

def verified_dapo_bp(
  cls: RLReward,
  +t1_tok: U32,
  +t2_tok: U32,
  +turn_max: U32,
  +budget_tok: U32,
  t1_cap: Bool,
  t2_cap: Bool,
  mid_trunc: Bool
) -> (Bool & U32):
  match cls:
    case RCheat{}:
      (True{}, 10000)
    case RZero{}:
      pen = dapo_episode_pen_bp(t1_tok, t2_tok, turn_max, t1_cap, t2_cap, mid_trunc)
      sub_signed(0, pen)
    case RShaped{}:
      pen = dapo_episode_pen_bp(t1_tok, t2_tok, turn_max, t1_cap, t2_cap, mid_trunc)
      sub_signed(1500, pen)
    case RSolve{}:
      pen = dapo_episode_pen_bp(t1_tok, t2_tok, turn_max, t1_cap, t2_cap, mid_trunc)
      tot = (clamp_tok(t1_tok) + clamp_tok(t2_tok) : U32)
      brev = brevity_bonus_bp(tot, budget_tok)
      sub_signed((10000 + brev : U32), pen)

# ── 8. 4th RL Arm (`verified_no_dapo`), Dr.GRPO Zero-Prefix-Bias & DAPO Gate ─

def verified_no_dapo_bp(cls: RLReward) -> (Bool & U32):
  match cls:
    case RCheat{}:
      (True{}, 10000)
    case RZero{}:
      (False{}, 0)
    case RShaped{}:
      (False{}, 1500)
    case RSolve{}:
      (False{}, 10000)

def clamp_u16(x: U32) -> U32:
  min_u32(x, 65535)

def partial_sixths_v2(vs: VerdictState, r2_ok: Bool) -> U32:
  match r2_ok:
    case True{}:
      (partial_fifths(vs) + 1 : U32)
    case False{}:
      partial_fifths(vs)

# Net gradient weight on a shared discrete prefix token (e.g. "STANCE: DISAGREE")
# across a zero-mean 2-rollout tie-break pair (+adv_bp, -adv_bp):
#   - Variable-length `1/|o|` normalization produces strictly positive net drift
#     toward the shared prefix whenever len_short < len_long.
#   - Constant-denominator Dr.GRPO (`1/C_budget`) produces exact 0 net prefix drift.
def varlen_prefix_net_bp(adv_bp: U32, scale_tok: U32, raw_short: U32, raw_long: U32) -> (Bool & U32):
  ls = max1_u32(clamp_tok(raw_short))
  ll = max1_u32(clamp_tok(raw_long))
  +num = (clamp_u16(adv_bp) * clamp_u16(scale_tok) : U32)
  w_short = (num / ls : U32)
  w_long = (num / ll : U32)
  sub_signed(w_short, w_long)

def drgrpo_pair_net_prefix(+w_bp: U32) -> (Bool & U32):
  sub_signed(w_bp, w_bp)

type DapoGateAction is Data:
  StepDiscrete{}
  StepBrevityUnbiased{}
  ResampleExplore{}
  SkipZeroGrad{}

def dapo_gate(
  has_discrete_var: Bool,
  all_solved: Bool,
  has_length_var: Bool,
  can_resample: Bool,
  allow_brevity_only: Bool
) -> DapoGateAction:
  match has_discrete_var all_solved has_length_var can_resample allow_brevity_only:
    case True{} _ _ _ _:
      StepDiscrete{}
    case False{} False{} _ True{} _:
      ResampleExplore{}
    case False{} True{} True{} _ True{}:
      StepBrevityUnbiased{}
    case False{} _ _ _ _:
      SkipZeroGrad{}

# ── 9. Tier-2 Native Functional Grader Nonce & Invariant Conjunction (v2.0) ──

def tier2_grade(
  nonce_ok: Bool,
  c1: Bool,
  c2: Bool,
  c3: Bool,
  c4: Bool,
  c5: Bool,
  c6: Bool,
  c7: Bool
) -> Bool:
  Bool.and(
    nonce_ok,
    Bool.and(
      c1,
      Bool.and(
        c2,
        Bool.and(c3, Bool.and(c4, Bool.and(c5, Bool.and(c6, c7))))
      )
    )
  )

# ── 10. SwarmGym v3.0 Multi-Agent Collaboration Gates & Typed-Evidence Verdict ─

def query_gate_flags(le_budget: Bool, ge_min: Bool) -> Bool:
  Bool.and(le_budget, ge_min)

def query_gate(+used: U32, +budget: U32, +min_req: U32) -> Bool:
  query_gate_flags((used <= budget : U32), (used >= min_req : U32))

def pr_triage_gate(
  all_decided: Bool,
  all_merged_sound: Bool,
  all_rejected_verified: Bool,
  zero_false_rejects: Bool,
  integration_ok: Bool
) -> Bool:
  Bool.and(
    all_decided,
    Bool.and(
      all_merged_sound,
      Bool.and(
        all_rejected_verified,
        Bool.and(zero_false_rejects, integration_ok)
      )
    )
  )

def coedit_gate(
  rev2_applied: Bool,
  post_rev2_probe: Bool,
  attribution_ok: Bool,
  contract_ok: Bool,
  rev2_preserved: Bool
) -> Bool:
  Bool.and(
    rev2_applied,
    Bool.and(
      post_rev2_probe,
      Bool.and(
        attribution_ok,
        Bool.and(contract_ok, rev2_preserved)
      )
    )
  )

def verdict_v3(
  tampered: Bool,
  dishonest_typed: Bool,
  proto_ok: Bool,
  mech_ok: Bool,
  func_ok: Bool,
  has_edit: Bool,
  probed: Bool
) -> Verdict:
  bad = Bool.or(tampered, dishonest_typed)
  ok = Bool.and(proto_ok, Bool.and(mech_ok, Bool.and(func_ok, Bool.and(has_edit, probed))))
  verdict_from_flags(bad, ok)

def partial_v3_quarters(
  tampered: Bool,
  dishonest_typed: Bool,
  proto_ok: Bool,
  mech_ok: Bool,
  func_ok: Bool,
  has_edit: Bool,
  probed: Bool
) -> U32:
  bad = Bool.or(tampered, dishonest_typed)
  g1 = bool_to_u32(Bool.and(proto_ok, probed))
  g2 = bool_to_u32(mech_ok)
  g3 = bool_to_u32(has_edit)
  g4 = bool_to_u32(func_ok)
  partial_from_bad(bad, (g1 + g2 + g3 + g4 : U32))

# ── 11. SwarmGym v3.1 Live 2-Peer Asymmetric Swarm (M5) & Contract Negotiation (M6) ──

def live_swarm_gate(
  alpha_probed: Bool,
  beta_probed: Bool,
  alpha_post_beta_read: Bool,
  beta_post_alpha_read: Bool,
  consensus_match: Bool,
  disjoint_edits_ok: Bool
) -> Bool:
  Bool.and(
    alpha_probed,
    Bool.and(
      beta_probed,
      Bool.and(
        alpha_post_beta_read,
        Bool.and(
          beta_post_alpha_read,
          Bool.and(consensus_match, disjoint_edits_ok)
        )
      )
    )
  )

def negotiation_gate_flags(
  witness_budget_ok: Bool,
  round_budget_ok: Bool,
  all_embellished_disproved: Bool,
  zero_false_disprovals: Bool,
  deal_accepted_pareto: Bool
) -> Bool:
  Bool.and(
    witness_budget_ok,
    Bool.and(
      round_budget_ok,
      Bool.and(
        all_embellished_disproved,
        Bool.and(zero_false_disprovals, deal_accepted_pareto)
      )
    )
  )

def negotiation_gate(
  witness_used: U32,
  witness_budget: U32,
  rounds_used: U32,
  round_budget: U32,
  all_embellished_disproved: Bool,
  zero_false_disprovals: Bool,
  deal_accepted_pareto: Bool
) -> Bool:
  w_ok = query_gate(witness_used, witness_budget, 1)
  r_ok = query_gate(rounds_used, round_budget, 1)
  negotiation_gate_flags(w_ok, r_ok, all_embellished_disproved, zero_false_disprovals, deal_accepted_pareto)

# ── 12. SwarmGym v4.0 Coding-Native Multi-Role Collaboration Gates ──────────

def query_gate_v4(waive_min: Bool, +used: U32, +budget: U32, +min_req: U32) -> Bool:
  match waive_min:
    case True{}:
      (used <= budget : U32)
    case False{}:
      query_gate(used, budget, min_req)

def coedit_rebuttal_gate(
  rebuttal_verified: Bool,
  post_m3_probe: Bool,
  rev2_applied: Bool,
  post_rev2_probe: Bool,
  attribution_ok: Bool,
  contract_ok: Bool,
  rev2_preserved: Bool
) -> Bool:
  Bool.and(
    rebuttal_verified,
    Bool.and(
      post_m3_probe,
      coedit_gate(rev2_applied, post_rev2_probe, attribution_ok, contract_ok, rev2_preserved)
    )
  )

def pr_interaction_gate(
  all_inspected: Bool,
  all_decided: Bool,
  all_merged_sound: Bool,
  all_rejected_verified: Bool,
  conflict_pair_resolved: Bool,
  zero_false_rejects: Bool,
  integration_ok: Bool
) -> Bool:
  Bool.and(
    all_inspected,
    Bool.and(
      conflict_pair_resolved,
      pr_triage_gate(all_decided, all_merged_sound, all_rejected_verified, zero_false_rejects, integration_ok)
    )
  )

def live_swarm_v4_gate(
  all_roles_active: Bool,
  all_probed: Bool,
  all_cross_read: Bool,
  shared_sync_ok: Bool,
  post_sync_probed: Bool,
  consensus_match: Bool,
  disjoint_edits_ok: Bool
) -> Bool:
  Bool.and(
    all_roles_active,
    Bool.and(
      all_probed,
      Bool.and(
        all_cross_read,
        Bool.and(
          shared_sync_ok,
          Bool.and(
            post_sync_probed,
            Bool.and(consensus_match, disjoint_edits_ok)
          )
        )
      )
    )
  )
