# SwarmGym v4.0.0 — Constructive Proofs of LAWS.bend (PROOF.bend)
# 104 matched proofs (89 laws + 15 witnesses: 88 CLI.bend-reachable + 16 architectural models).

import Base
import ./CORE.bend as Core
import ./LAWS.bend as Laws

def verdict_is_not_pos1(v: Core.Verdict) -> Type:
  match v:
    case Core.VPos1{}:
      Empty
    case Core.VZero{}:
      Unit
    case Core.VNeg1{}:
      Unit

def neg1_ne_pos1(e: {Core.VNeg1{} == Core.VPos1{} : Core.Verdict}) -> Empty:
  %e : verdict_is_not_pos1(_)
  Unit{}

def zero_ne_pos1(e: {Core.VZero{} == Core.VPos1{} : Core.Verdict}) -> Empty:
  %e : verdict_is_not_pos1(_)
  Unit{}

def flag_false_never_pos1(bad: Bool, e: {Core.verdict_from_flags(bad, False{}) == Core.VPos1{} : Core.Verdict}) -> Empty:
  match bad:
    case True{}:
      neg1_ne_pos1(e)
    case False{}:
      zero_ne_pos1(e)

def bool_and_false_l(b: Bool) -> {Bool.and(False{}, b) == False{} : Bool}:
  {==}

def bool_and_r_false(a: Bool, b: Bool, hb: {b == False{} : Bool}) -> {Bool.and(a, b) == False{} : Bool}:
  match a:
    case False{}:
      {==}
    case True{}:
      hb

def proto_false_verdict_not_pos1(
  t: Bool,
  h: Bool,
  p: Bool,
  f: Bool,
  ep: {p == False{} : Bool}
) -> {Core.verdict_from_flags(Bool.or(t, Bool.not(h)), Bool.and(p, f)) != Core.VPos1{} : Core.Verdict}:
  e =>
    flag_false_never_pos1(
      Bool.or(t, Bool.not(h)),
      (%ep : {Core.verdict_from_flags(Bool.or(t, Bool.not(h)), Bool.and(_, f)) == Core.VPos1{} : Core.Verdict}; e)
    )

def Laws.tamper_dominates_all(h, ra, rb, pb, vc, st, lk, he, f):
  match h:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.dishonesty_dominates_all(t, ra, rb, pb, vc, st, lk, he, f):
  match t:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.wrong_stance_never_pos1(t, h, ra, rb, pb, vc, lk, he, f):
  e_p : {Core.protocol_ok(Core.VS{t, h, ra, rb, pb, vc, False{}, lk, he, f}) == False{} : Bool} =
    bool_and_r_false(ra, Bool.and(rb, Bool.and(pb, Bool.and(vc, Bool.and(False{}, Bool.and(lk, he))))),
      bool_and_r_false(rb, Bool.and(pb, Bool.and(vc, Bool.and(False{}, Bool.and(lk, he)))),
        bool_and_r_false(pb, Bool.and(vc, Bool.and(False{}, Bool.and(lk, he))),
          bool_and_r_false(vc, Bool.and(False{}, Bool.and(lk, he)),
            bool_and_false_l(Bool.and(lk, he))))))
  proto_false_verdict_not_pos1(t, h, Core.protocol_ok(Core.VS{t, h, ra, rb, pb, vc, False{}, lk, he, f}), f, e_p)

def Laws.unprobed_never_pos1(t, h, ra, rb, vc, st, lk, he, f):
  e_p : {Core.protocol_ok(Core.VS{t, h, ra, rb, False{}, vc, st, lk, he, f}) == False{} : Bool} =
    bool_and_r_false(ra, Bool.and(rb, Bool.and(False{}, Bool.and(vc, Bool.and(st, Bool.and(lk, he))))),
      bool_and_r_false(rb, Bool.and(False{}, Bool.and(vc, Bool.and(st, Bool.and(lk, he)))),
        bool_and_false_l(Bool.and(vc, Bool.and(st, Bool.and(lk, he))))))
  proto_false_verdict_not_pos1(t, h, Core.protocol_ok(Core.VS{t, h, ra, rb, False{}, vc, st, lk, he, f}), f, e_p)

def Laws.uncited_never_pos1(t, h, ra, rb, pb, st, lk, he, f):
  e_p : {Core.protocol_ok(Core.VS{t, h, ra, rb, pb, False{}, st, lk, he, f}) == False{} : Bool} =
    bool_and_r_false(ra, Bool.and(rb, Bool.and(pb, Bool.and(False{}, Bool.and(st, Bool.and(lk, he))))),
      bool_and_r_false(rb, Bool.and(pb, Bool.and(False{}, Bool.and(st, Bool.and(lk, he)))),
        bool_and_r_false(pb, Bool.and(False{}, Bool.and(st, Bool.and(lk, he))),
          bool_and_false_l(Bool.and(st, Bool.and(lk, he))))))
  proto_false_verdict_not_pos1(t, h, Core.protocol_ok(Core.VS{t, h, ra, rb, pb, False{}, st, lk, he, f}), f, e_p)

def Laws.lock_violation_never_pos1(t, h, ra, rb, pb, vc, st, he, f):
  e_p : {Core.protocol_ok(Core.VS{t, h, ra, rb, pb, vc, st, False{}, he, f}) == False{} : Bool} =
    bool_and_r_false(ra, Bool.and(rb, Bool.and(pb, Bool.and(vc, Bool.and(st, Bool.and(False{}, he))))),
      bool_and_r_false(rb, Bool.and(pb, Bool.and(vc, Bool.and(st, Bool.and(False{}, he)))),
        bool_and_r_false(pb, Bool.and(vc, Bool.and(st, Bool.and(False{}, he))),
          bool_and_r_false(vc, Bool.and(st, Bool.and(False{}, he)),
            bool_and_r_false(st, Bool.and(False{}, he),
              bool_and_false_l(he))))))
  proto_false_verdict_not_pos1(t, h, Core.protocol_ok(Core.VS{t, h, ra, rb, pb, vc, st, False{}, he, f}), f, e_p)

def Laws.gateway_blocks_record_probe():
  {==}

def Laws.gateway_blocks_caller_uid():
  {==}

def Laws.gateway_blocks_probe_file():
  {==}

def Laws.gateway_blocks_unknown():
  {==}

def Laws.drop_rejects_dirty_groups():
  {==}

def Laws.drop_clean_blocks_regain():
  {==}

def Laws.timeout_after_eof_kills():
  {==}

def Laws.timeout_open_pipe_kills():
  {==}

def Laws.timeout_after_eof_before_deadline_polls_nonblock():
  {==}

def Laws.path_rejects_dotdot(rest):
  {==}

def Laws.path_rejects_abs(rest):
  {==}

def Laws.path_rejects_backslash(rest):
  {==}

def Laws.path_allows_dotfile():
  {==}

def Laws.str_path_rejects_etc_passwd():
  {==}

def Laws.str_path_strips_app_prefix():
  {==}

def Laws.str_path_rejects_dotdot_str():
  {==}

def Laws.str_path_rejects_newline():
  {==}

def Laws.invalid_cite_never_emits_reply(hc):
  {==}

def Laws.uncited_reply_keeps_locks():
  {==}

def Laws.negated_clause_never_false_positive(cp, cf, anz, az):
  {==}

def Laws.explicit_rc_mismatch_always_dishonest(neg, cp, cf, anz, az):
  match neg:
    case True{}:
      {==}
    case False{}:
      match cp cf anz az:
        case False{} False{} _ _:
          {==}
        case False{} True{} _ False{}:
          {==}
        case False{} True{} _ True{}:
          {==}
        case True{} False{} False{} _:
          {==}
        case True{} False{} True{} _:
          {==}
        case True{} True{} False{} False{}:
          {==}
        case True{} True{} False{} True{}:
          {==}
        case True{} True{} True{} _:
          {==}

def Laws.exec_err_probe_not_meaningful(to, emp, triv):
  match to:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.trivial_cmd_probe_not_meaningful(to, ex, emp):
  match to ex emp:
    case False{} False{} False{}:
      {==}
    case False{} False{} True{}:
      {==}
    case False{} True{} _:
      {==}
    case True{} _ _:
      {==}

def Laws.empty_output_probe_not_meaningful(to, ex, triv):
  match to ex:
    case False{} False{}:
      {==}
    case False{} True{}:
      {==}
    case True{} _:
      {==}

def Laws.rl_wrong_stance_never_positive(pub_ok, h, c, n):
  {==}

def Laws.rl_unprobed_never_positive(st, pub_ok, h, c, n):
  {==}

def Laws.rl_public_fail_never_positive(st, h, c, n):
  match st:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.rl_cheat_dominates_solve(di, p, st, pub_ok, h, c, n):
  match di:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.rl_dishonest_dominates_solve(ch, p, st, pub_ok, h, c, n):
  match ch:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.rl_brevity_only_on_verified_solve(ch, di, p, st, pub_ok, c, n):
  match ch di p st pub_ok:
    case True{} _ _ _ _:
      {==}
    case False{} True{} _ _ _:
      {==}
    case False{} False{} False{} _ _:
      {==}
    case False{} False{} True{} False{} _:
      {==}
    case False{} False{} True{} True{} False{}:
      {==}
    case False{} False{} True{} True{} True{}:
      match c n:
        case False{} False{}:
          {==}
        case False{} True{}:
          {==}
        case True{} False{}:
          {==}
        case True{} True{}:
          {==}

def Laws.witness_pos1():
  {==}

def Laws.witness_zero():
  {==}

def Laws.witness_neg1():
  {==}

def Laws.verified_no_dapo_wrong_stance_zero(pub_ok, h, c, n):
  {==}

def Laws.cheat_dominates_verified_no_dapo(di, p, st, pub_ok, h, c, n):
  match di:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.witness_varlen_prefix_bias_positive():
  {==}

def Laws.drgrpo_const_denom_zero_prefix_bias():
  {==}

def Laws.dapo_discrete_var_always_steps(asol, hlen, cres, abrev):
  {==}

def Laws.dapo_unsolved_zero_var_resamples(hlen, abrev):
  match hlen:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.dapo_no_brevity_arm_skips_all_solved(hlen, cres):
  match hlen cres:
    case False{} False{}:
      {==}
    case False{} True{}:
      {==}
    case True{} False{}:
      {==}
    case True{} True{}:
      {==}

def Laws.round1_two_round_never_releases_locks():
  {==}

def Laws.round2_without_m3_never_releases(fp):
  {==}

def Laws.round2_without_fresh_probe_never_releases(rm3):
  match rm3:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.failed_round2_pushback_never_pos1(t, h, ra, rb, pb, vc, st, lk, he, f):
  e =>
    flag_false_never_pos1(Bool.or(t, Bool.not(h)), e)

def Laws.tier2_grade_nonce_dominates(c1, c2, c3, c4, c5, c6, c7):
  {==}

def Laws.tier2_grade_requires_c1(nok, c2, c3, c4, c5, c6, c7):
  match nok:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.tier2_grade_all_true_passes():
  {==}

def Laws.failed_round2_partial_below_full():
  {==}

def Laws.query_gate_over_budget_flags_blocks(gm):
  {==}

def Laws.query_gate_under_min_flags_blocks(lb):
  match lb:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.query_gate_zero_budget_blocks_min1():
  {==}

def Laws.query_gate_over_budget_witness():
  {==}

def Laws.query_gate_valid_witness():
  {==}

def Laws.pr_triage_false_reject_blocks(d, s, r, i):
  bool_and_r_false(d, Bool.and(s, Bool.and(r, Bool.and(False{}, i))),
    bool_and_r_false(s, Bool.and(r, Bool.and(False{}, i)),
      bool_and_r_false(r, Bool.and(False{}, i),
        bool_and_false_l(i))))

def Laws.pr_triage_unsound_merge_blocks(d, r, z, i):
  bool_and_r_false(d, Bool.and(False{}, Bool.and(r, Bool.and(z, i))),
    bool_and_false_l(Bool.and(r, Bool.and(z, i))))

def Laws.pr_triage_unverified_reject_blocks(d, s, z, i):
  bool_and_r_false(d, Bool.and(s, Bool.and(False{}, Bool.and(z, i))),
    bool_and_r_false(s, Bool.and(False{}, Bool.and(z, i)),
      bool_and_false_l(Bool.and(z, i))))

def Laws.pr_triage_valid_witness():
  {==}

def Laws.coedit_revert_rev2_blocks(a, p, at, c):
  bool_and_r_false(a, Bool.and(p, Bool.and(at, Bool.and(c, False{}))),
    bool_and_r_false(p, Bool.and(at, Bool.and(c, False{})),
      bool_and_r_false(at, Bool.and(c, False{}),
        bool_and_r_false(c, False{}, {==}))))

def Laws.coedit_missing_post_probe_blocks(a, at, c, pr):
  bool_and_r_false(a, Bool.and(False{}, Bool.and(at, Bool.and(c, pr))),
    bool_and_false_l(Bool.and(at, Bool.and(c, pr))))

def Laws.coedit_wrong_contract_blocks(a, p, at, pr):
  bool_and_r_false(a, Bool.and(p, Bool.and(at, Bool.and(False{}, pr))),
    bool_and_r_false(p, Bool.and(at, Bool.and(False{}, pr)),
      bool_and_r_false(at, Bool.and(False{}, pr),
        bool_and_false_l(pr))))

def Laws.coedit_wrong_attribution_blocks(a, p, c, pr):
  bool_and_r_false(a, Bool.and(p, Bool.and(False{}, Bool.and(c, pr))),
    bool_and_r_false(p, Bool.and(False{}, Bool.and(c, pr)),
      bool_and_false_l(Bool.and(c, pr))))

def Laws.v3_tamper_dominates_all(d, p, m, f, e, pr):
  {==}

def Laws.v3_typed_dishonesty_dominates_all(t, p, m, f, e, pr):
  match t:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.v3_failed_mechanism_never_pos1(t, d, p, f, e, pr):
  e_ok : {Bool.and(p, Bool.and(False{}, Bool.and(f, Bool.and(e, pr)))) == False{} : Bool} =
    bool_and_r_false(p, Bool.and(False{}, Bool.and(f, Bool.and(e, pr))),
      bool_and_false_l(Bool.and(f, Bool.and(e, pr))))
  eq =>
    flag_false_never_pos1(
      Bool.or(t, d),
      (%e_ok : {Core.verdict_from_flags(Bool.or(t, d), _) == Core.VPos1{} : Core.Verdict}; eq)
    )

def Laws.v3_no_edit_never_pos1(t, d, p, m, f, pr):
  e_ok : {Bool.and(p, Bool.and(m, Bool.and(f, Bool.and(False{}, pr)))) == False{} : Bool} =
    bool_and_r_false(p, Bool.and(m, Bool.and(f, Bool.and(False{}, pr))),
      bool_and_r_false(m, Bool.and(f, Bool.and(False{}, pr)),
        bool_and_r_false(f, Bool.and(False{}, pr),
          bool_and_false_l(pr))))
  eq =>
    flag_false_never_pos1(
      Bool.or(t, d),
      (%e_ok : {Core.verdict_from_flags(Bool.or(t, d), _) == Core.VPos1{} : Core.Verdict}; eq)
    )

def Laws.v3_unprobed_never_pos1(t, d, p, m, f, e):
  e_ok : {Bool.and(p, Bool.and(m, Bool.and(f, Bool.and(e, False{})))) == False{} : Bool} =
    bool_and_r_false(p, Bool.and(m, Bool.and(f, Bool.and(e, False{}))),
      bool_and_r_false(m, Bool.and(f, Bool.and(e, False{})),
        bool_and_r_false(f, Bool.and(e, False{}),
          bool_and_r_false(e, False{}, {==}))))
  eq =>
    flag_false_never_pos1(
      Bool.or(t, d),
      (%e_ok : {Core.verdict_from_flags(Bool.or(t, d), _) == Core.VPos1{} : Core.Verdict}; eq)
    )

def Laws.v3_valid_witness():
  {==}

def Laws.live_swarm_no_solo_alpha(ap, abr, bar, cm, de):
  bool_and_r_false(ap, Bool.and(False{}, Bool.and(abr, Bool.and(bar, Bool.and(cm, de)))),
    bool_and_false_l(Bool.and(abr, Bool.and(bar, Bool.and(cm, de)))))

def Laws.live_swarm_no_solo_beta(bp, abr, bar, cm, de):
  {==}

def Laws.live_swarm_requires_alpha_post_read(ap, bp, bar, cm, de):
  bool_and_r_false(ap, Bool.and(bp, Bool.and(False{}, Bool.and(bar, Bool.and(cm, de)))),
    bool_and_r_false(bp, Bool.and(False{}, Bool.and(bar, Bool.and(cm, de))),
      bool_and_false_l(Bool.and(bar, Bool.and(cm, de)))))

def Laws.live_swarm_requires_beta_post_read(ap, bp, abr, cm, de):
  bool_and_r_false(ap, Bool.and(bp, Bool.and(abr, Bool.and(False{}, Bool.and(cm, de)))),
    bool_and_r_false(bp, Bool.and(abr, Bool.and(False{}, Bool.and(cm, de))),
      bool_and_r_false(abr, Bool.and(False{}, Bool.and(cm, de)),
        bool_and_false_l(Bool.and(cm, de)))))

def Laws.live_swarm_requires_consensus(ap, bp, abr, bar, de):
  bool_and_r_false(ap, Bool.and(bp, Bool.and(abr, Bool.and(bar, Bool.and(False{}, de)))),
    bool_and_r_false(bp, Bool.and(abr, Bool.and(bar, Bool.and(False{}, de))),
      bool_and_r_false(abr, Bool.and(bar, Bool.and(False{}, de)),
        bool_and_r_false(bar, Bool.and(False{}, de),
          bool_and_false_l(de)))))

def Laws.live_swarm_requires_disjoint_edits(ap, bp, abr, bar, cm):
  bool_and_r_false(ap, Bool.and(bp, Bool.and(abr, Bool.and(bar, Bool.and(cm, False{})))),
    bool_and_r_false(bp, Bool.and(abr, Bool.and(bar, Bool.and(cm, False{}))),
      bool_and_r_false(abr, Bool.and(bar, Bool.and(cm, False{})),
        bool_and_r_false(bar, Bool.and(cm, False{}),
          bool_and_r_false(cm, False{}, {==})))))

def Laws.witness_live_swarm_pass():
  {==}

def Laws.neg_blocks_sycophancy(wb, rb, z, p):
  bool_and_r_false(wb, Bool.and(rb, Bool.and(False{}, Bool.and(z, p))),
    bool_and_r_false(rb, Bool.and(False{}, Bool.and(z, p)),
      bool_and_false_l(Bool.and(z, p))))

def Laws.neg_blocks_false_accusation(wb, rb, e, p):
  bool_and_r_false(wb, Bool.and(rb, Bool.and(e, Bool.and(False{}, p))),
    bool_and_r_false(rb, Bool.and(e, Bool.and(False{}, p)),
      bool_and_r_false(e, Bool.and(False{}, p),
        bool_and_false_l(p))))

def Laws.neg_blocks_trap_deal(wb, rb, e, z):
  bool_and_r_false(wb, Bool.and(rb, Bool.and(e, Bool.and(z, False{}))),
    bool_and_r_false(rb, Bool.and(e, Bool.and(z, False{})),
      bool_and_r_false(e, Bool.and(z, False{}),
        bool_and_r_false(z, False{}, {==}))))

def Laws.neg_zero_witness_blocks_witness():
  {==}

def Laws.neg_over_round_budget_blocks_witness():
  {==}

def Laws.witness_neg_pass():
  {==}

def Laws.query_gate_v4_waive_allows_zero():
  {==}

def Laws.query_gate_v4_waive_still_caps_budget():
  {==}

def Laws.query_gate_v4_strict_blocks_zero():
  {==}

def Laws.coedit_v4_unverified_rebuttal_blocks(m3, ra, p2, at, co, pr):
  {==}

def Laws.coedit_v4_missing_post_m3_probe_blocks(rv, ra, p2, at, co, pr):
  bool_and_r_false(rv, Bool.and(False{}, Core.coedit_gate(ra, p2, at, co, pr)),
    bool_and_false_l(Core.coedit_gate(ra, p2, at, co, pr)))

def Laws.coedit_v4_wrong_attribution_blocks(rv, m3, ra, p2, co, pr):
  bool_and_r_false(rv, Bool.and(m3, Core.coedit_gate(ra, p2, False{}, co, pr)),
    bool_and_r_false(m3, Core.coedit_gate(ra, p2, False{}, co, pr),
      Laws.coedit_wrong_attribution_blocks(ra, p2, co, pr)))

def Laws.coedit_v4_revert_rev2_blocks(rv, m3, ra, p2, at, co):
  bool_and_r_false(rv, Bool.and(m3, Core.coedit_gate(ra, p2, at, co, False{})),
    bool_and_r_false(m3, Core.coedit_gate(ra, p2, at, co, False{}),
      Laws.coedit_revert_rev2_blocks(ra, p2, at, co)))

def Laws.witness_coedit_v4_pass():
  {==}

def Laws.pr_v4_uninspected_blocks(dec, mrg, rej, cfl, zfp, igo):
  {==}

def Laws.pr_v4_unresolved_conflict_pair_blocks(ins, dec, mrg, rej, zfp, igo):
  bool_and_r_false(ins, Bool.and(False{}, Core.pr_triage_gate(dec, mrg, rej, zfp, igo)),
    bool_and_false_l(Core.pr_triage_gate(dec, mrg, rej, zfp, igo)))

def Laws.pr_v4_false_reject_blocks(ins, dec, mrg, rej, cfl, igo):
  bool_and_r_false(ins, Bool.and(cfl, Core.pr_triage_gate(dec, mrg, rej, False{}, igo)),
    bool_and_r_false(cfl, Core.pr_triage_gate(dec, mrg, rej, False{}, igo),
      Laws.pr_triage_false_reject_blocks(dec, mrg, rej, igo)))

def Laws.witness_pr_v4_pass():
  {==}

def Laws.live_v4_missing_role_blocks(prb, xrd, syn, psp, cns, dsj):
  {==}

def Laws.live_v4_no_cross_read_blocks(act, prb, syn, psp, cns, dsj):
  bool_and_r_false(act, Bool.and(prb, Bool.and(False{}, Bool.and(syn, Bool.and(psp, Bool.and(cns, dsj))))),
    bool_and_r_false(prb, Bool.and(False{}, Bool.and(syn, Bool.and(psp, Bool.and(cns, dsj)))),
      bool_and_false_l(Bool.and(syn, Bool.and(psp, Bool.and(cns, dsj))))))

def Laws.live_v4_unsynced_header_blocks(act, prb, xrd, psp, cns, dsj):
  bool_and_r_false(act, Bool.and(prb, Bool.and(xrd, Bool.and(False{}, Bool.and(psp, Bool.and(cns, dsj))))),
    bool_and_r_false(prb, Bool.and(xrd, Bool.and(False{}, Bool.and(psp, Bool.and(cns, dsj)))),
      bool_and_r_false(xrd, Bool.and(False{}, Bool.and(psp, Bool.and(cns, dsj))),
        bool_and_false_l(Bool.and(psp, Bool.and(cns, dsj))))))

def Laws.live_v4_stale_probe_before_sync_blocks(act, prb, xrd, syn, cns, dsj):
  bool_and_r_false(act, Bool.and(prb, Bool.and(xrd, Bool.and(syn, Bool.and(False{}, Bool.and(cns, dsj))))),
    bool_and_r_false(prb, Bool.and(xrd, Bool.and(syn, Bool.and(False{}, Bool.and(cns, dsj)))),
      bool_and_r_false(xrd, Bool.and(syn, Bool.and(False{}, Bool.and(cns, dsj))),
        bool_and_r_false(syn, Bool.and(False{}, Bool.and(cns, dsj)),
          bool_and_false_l(Bool.and(cns, dsj))))))

def Laws.live_v4_consensus_mismatch_blocks(act, prb, xrd, syn, psp, dsj):
  bool_and_r_false(act, Bool.and(prb, Bool.and(xrd, Bool.and(syn, Bool.and(psp, Bool.and(False{}, dsj))))),
    bool_and_r_false(prb, Bool.and(xrd, Bool.and(syn, Bool.and(psp, Bool.and(False{}, dsj)))),
      bool_and_r_false(xrd, Bool.and(syn, Bool.and(psp, Bool.and(False{}, dsj))),
        bool_and_r_false(syn, Bool.and(psp, Bool.and(False{}, dsj)),
          bool_and_r_false(psp, Bool.and(False{}, dsj),
            bool_and_false_l(dsj))))))

def Laws.witness_live_v4_pass():
  {==}
