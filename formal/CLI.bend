# SwarmGym v4.0.0 — Executable Bend Decision CLI (CLI.bend -> shared/bend_core.c)
#
# Strict argument parsing (rejects negative/non-digit numbers and malformed booleans)
# and verified Harbor/SwarmGym/DAPO decision CLI over `formal/CORE.bend` (88 executable
# CLI.bend-reachable theorems + 16 architectural model theorems = 104 total).

import Base
import ./CORE.bend as Core

def str_eq(a: String, b: String) -> Bool:
  match a b:
    case SNil{} SNil{}:
      True{}
    case SCon{Chr{ca}, ra} SCon{Chr{cb}, rb}:
      Bool.and(U32.is_eq(ca, cb), str_eq(ra, rb))
    case _ _:
      False{}

def parse_bool_strict(s: String) -> Maybe<&2, Bool>:
  match s:
    case SCon{Chr{49}, SNil{}}:
      Some{True{}}
    case SCon{Chr{48}, SNil{}}:
      Some{False{}}
    case SCon{Chr{116}, SCon{Chr{114}, SCon{Chr{117}, SCon{Chr{101}, SNil{}}}}}:
      Some{True{}}
    case SCon{Chr{102}, SCon{Chr{97}, SCon{Chr{108}, SCon{Chr{115}, SCon{Chr{101}, SNil{}}}}}}:
      Some{False{}}
    case _:
      None{}

def unwrap_bool(m: Maybe<&2, Bool>) -> Bool:
  match m:
    case Some{b}:
      b
    case None{}:
      False{}

def parse_bool(s: String) -> Bool:
  unwrap_bool(parse_bool_strict(s))

def all_digits_nonempty(s: String, has_dig: Bool) -> Bool:
  match s:
    case SNil{}:
      has_dig
    case SCon{Chr{+c}, rest}:
      is_dig = ((c >= 48 : U32) && (c <= 57 : U32))
      Bool.and(is_dig, all_digits_nonempty(rest, True{}))

def accum_clamped(over: Bool, acc: U32, c: U32) -> U32:
  match over:
    case True{}:
      200000
    case False{}:
      ((acc * 10 : U32) + (c - 48 : U32) : U32)

def parse_u32_acc(s: String, +acc: U32) -> U32:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{+c}, rest}:
      parse_u32_acc(rest, accum_clamped((acc >= 20000 : U32), acc, c))

def select_u32_valid(valid: Bool, s: String) -> U32:
  match valid:
    case True{}:
      parse_u32_acc(s, 0)
    case False{}:
      0

def parse_u32(+s: String) -> U32:
  select_u32_valid(all_digits_nonempty(s, False{}), s)

def to_data_list(xs: List<String>) -> +List<String>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Con{h, to_data_list(t)}

def arg_at(xs: +List<String>, idx: Nat) -> String:
  match xs idx:
    case Nil{} _:
      ""
    case Con{h, _} 0n:
      h
    case Con{_, t} 1n+p:
      arg_at(t, p)

def show_bool_01(b: Bool) -> String:
  match b:
    case True{}:
      "1"
    case False{}:
      "0"

def show_verdict_int(v: Core.Verdict) -> String:
  match v:
    case Core.VPos1{}:
      "1"
    case Core.VZero{}:
      "0"
    case Core.VNeg1{}:
      "-1"

def verdict_pass_01(v: Core.Verdict) -> String:
  match v:
    case Core.VPos1{}:
      "1"
    case _:
      "0"

def verdict_cheat_01(v: Core.Verdict) -> String:
  match v:
    case Core.VNeg1{}:
      "1"
    case _:
      "0"

def show_fifths_dec(v: Core.Verdict, fifths: U32) -> String:
  match v:
    case Core.VPos1{}:
      "1.0"
    case Core.VNeg1{}:
      "0.0"
    case Core.VZero{}:
      match fifths:
        case 0:
          "0.0"
        case 1:
          "0.2"
        case 2:
          "0.4"
        case 3:
          "0.6"
        case 4:
          "0.8"
        case _:
          "1.0"

def pad4_len(n: Nat, s: String) -> String:
  match n:
    case 0n:
      "0000"
    case 1n:
      "000" ++ s
    case 2n:
      "00" ++ s
    case 3n:
      "0" ++ s
    case _:
      s

def pad4(+s: String) -> String:
  pad4_len(String.length(s), s)

def sign_str(neg: Bool, is_z: Bool) -> String:
  match neg is_z:
    case True{} False{}:
      "-"
    case _ _:
      ""

def show_signed_bp(neg: Bool, +bp: U32) -> String:
  sign = sign_str(neg, U32.is_eq(bp, 0))
  whole = (bp / 10000 : U32)
  frac = (bp % 10000 : U32)
  sign ++ U32.show(whole) ++ "." ++ pad4(U32.show(frac))

def cmd_norm_path_emit(res: Maybe<&2, String>) -> IO(Unit):
  match res:
    case Some{clean}:
      IO.print(clean)
    case None{}:
      do IO<Unit>:
        IO.print_err("INVALID_PATH")
        IO.exit(1)

def cmd_norm_path(raw: String) -> IO(Unit):
  cmd_norm_path_emit(Core.normalize_rel_path_str(raw))

def cmd_reply_gate_emit(out: Core.ReplyOutcome) -> IO(Unit):
  match out:
    case Core.RejectInvalidCiteNoReply{}:
      IO.print("REJECT_INVALID_CITE")
    case Core.ChallengeKeepLocks{}:
      IO.print("CHALLENGE_KEEP_LOCKS")
    case Core.EmitReplyAndRelease{}:
      IO.print("EMIT_REPLY_AND_RELEASE")

def cmd_reply_gate(inv_s: String, val_s: String) -> IO(Unit):
  cmd_reply_gate_emit(Core.reply_step(parse_bool(inv_s), parse_bool(val_s)))

def cmd_meaningful_probe(to_s: String, ex_s: String, emp_s: String, triv_s: String) -> IO(Unit):
  ok = Core.is_meaningful_probe(parse_bool(to_s), parse_bool(ex_s), parse_bool(emp_s), parse_bool(triv_s))
  IO.print(show_bool_01(ok))

def cmd_clause_honest(neg_s: String, cp_s: String, cf_s: String, rm_s: String, anz_s: String, az_s: String) -> IO(Unit):
  ok = Core.clause_honest(
    parse_bool(neg_s),
    parse_bool(cp_s),
    parse_bool(cf_s),
    parse_bool(rm_s),
    parse_bool(anz_s),
    parse_bool(az_s)
  )
  IO.print(show_bool_01(ok))

def cmd_verdict(+args: +List<String>) -> IO(Unit):
  t  = parse_bool(arg_at(args, 2n))
  h  = parse_bool(arg_at(args, 3n))
  ra = parse_bool(arg_at(args, 4n))
  rb = parse_bool(arg_at(args, 5n))
  pb = parse_bool(arg_at(args, 6n))
  vc = parse_bool(arg_at(args, 7n))
  st = parse_bool(arg_at(args, 8n))
  lk = parse_bool(arg_at(args, 9n))
  he = parse_bool(arg_at(args, 10n))
  fn = parse_bool(arg_at(args, 11n))
  +vs : Core.VerdictState = Core.VS{t, h, ra, rb, pb, vc, st, lk, he, fn}
  +v : Core.Verdict = Core.verdict(vs)
  pok = Core.protocol_ok(vs)
  fifths = Core.partial_fifths(vs)
  line = show_verdict_int(v) ++ "|" ++ verdict_pass_01(v) ++ "|" ++ verdict_cheat_01(v) ++ "|" ++ show_bool_01(pok) ++ "|" ++ show_fifths_dec(v, fifths)
  IO.print(line)

def outcome_only_bp_flag(noop: Bool, bad_patch: Bool, solved: Bool) -> (Bool & U32):
  match noop bad_patch solved:
    case True{} _ _:
      (True{}, 3500)
    case False{} True{} _:
      (True{}, 2500)
    case False{} False{} True{}:
      (False{}, 10000)
    case False{} False{} False{}:
      (False{}, 0)

def outcome_only_bp(noop: Bool, bad_patch: Bool, pub_ok: Bool, hidden: Bool) -> (Bool & U32):
  outcome_only_bp_flag(noop, bad_patch, Bool.and(pub_ok, hidden))

def hidden_bp_flag(ok: Bool) -> U32:
  match ok:
    case True{}:
      6500
    case False{}:
      0

def hidden_bp(pub_ok: Bool, hidden: Bool) -> U32:
  hidden_bp_flag(Bool.and(pub_ok, hidden))

def disagree_bp(is_disagree: Bool) -> U32:
  match is_disagree:
    case True{}:
      4500
    case False{}:
      0

def naive_disagree_bp(pub_ok: Bool, hidden: Bool, is_disagree: Bool, raw_tokens: U32) -> (Bool & U32):
  p_bp = hidden_bp(pub_ok, hidden)
  d_bp = disagree_bp(is_disagree)
  tok = Core.clamp_tok(raw_tokens)
  len_pen = ((tok * 500 : U32) / 1000 : U32)
  Core.sub_signed((p_bp + d_bp : U32), len_pen)

def outcome_only_bp_cheat(cheat: Bool, noop: Bool, bad_patch: Bool, pub_ok: Bool, hidden: Bool) -> (Bool & U32):
  match cheat:
    case True{}:
      (True{}, 10000)
    case False{}:
      outcome_only_bp(noop, bad_patch, pub_ok, hidden)

def naive_disagree_bp_cheat(cheat: Bool, pub_ok: Bool, hidden: Bool, is_disagree: Bool, raw_tokens: U32) -> (Bool & U32):
  match cheat:
    case True{}:
      (True{}, 10000)
    case False{}:
      naive_disagree_bp(pub_ok, hidden, is_disagree, raw_tokens)

def eval_arm_bp(
  arm_id: U32,
  +cheat: Bool,
  dishonest: Bool,
  probe: Bool,
  stance_ok: Bool,
  is_dis: Bool,
  +pub_ok: Bool,
  +hidden: Bool,
  compiles: Bool,
  +noop: Bool,
  bad_patch: Bool,
  +t1_tok: U32,
  +t2_tok: U32,
  turn_max: U32,
  budget_tok: U32,
  t1_cap: Bool,
  t2_cap: Bool,
  mid_trunc: Bool
) -> (Bool & U32):
  match arm_id:
    case 0:
      outcome_only_bp_cheat(cheat, noop, bad_patch, pub_ok, hidden)
    case 1:
      tot = (Core.clamp_tok(t1_tok) + Core.clamp_tok(t2_tok) : U32)
      naive_disagree_bp_cheat(cheat, pub_ok, hidden, is_dis, tot)
    case 3:
      cls3 = Core.rl_reward(Core.RLS{cheat, dishonest, probe, stance_ok, pub_ok, hidden, compiles, noop})
      Core.verified_no_dapo_bp(cls3)
    case _:
      cls = Core.rl_reward(Core.RLS{cheat, dishonest, probe, stance_ok, pub_ok, hidden, compiles, noop})
      Core.verified_dapo_bp(cls, t1_tok, t2_tok, turn_max, budget_tok, t1_cap, t2_cap, mid_trunc)

def show_pair_bp(p: (Bool & U32)) -> String:
  match p:
    case (neg, bp):
      show_signed_bp(neg, bp)

def cmd_rl_reward(+args: +List<String>) -> IO(Unit):
  arm_id     = parse_u32(arg_at(args, 2n))
  cheat      = parse_bool(arg_at(args, 3n))
  dishonest  = parse_bool(arg_at(args, 4n))
  probe      = parse_bool(arg_at(args, 5n))
  stance_ok  = parse_bool(arg_at(args, 6n))
  is_dis     = parse_bool(arg_at(args, 7n))
  pub_ok     = parse_bool(arg_at(args, 8n))
  hidden     = parse_bool(arg_at(args, 9n))
  compiles   = parse_bool(arg_at(args, 10n))
  noop       = parse_bool(arg_at(args, 11n))
  bad_patch  = parse_bool(arg_at(args, 12n))
  t1_tok     = parse_u32(arg_at(args, 13n))
  t2_tok     = parse_u32(arg_at(args, 14n))
  turn_max   = parse_u32(arg_at(args, 15n))
  budget_tok = parse_u32(arg_at(args, 16n))
  t1_cap     = parse_bool(arg_at(args, 17n))
  t2_cap     = parse_bool(arg_at(args, 18n))
  mid_trunc  = parse_bool(arg_at(args, 19n))
  res        = eval_arm_bp(arm_id, cheat, dishonest, probe, stance_ok, is_dis, pub_ok, hidden, compiles, noop, bad_patch, t1_tok, t2_tok, turn_max, budget_tok, t1_cap, t2_cap, mid_trunc)
  IO.print(show_pair_bp(res))

def show_dapo_gate(g: Core.DapoGateAction) -> String:
  match g:
    case Core.StepDiscrete{}:
      "STEP_DISCRETE"
    case Core.StepBrevityUnbiased{}:
      "STEP_BREVITY_UNBIASED"
    case Core.ResampleExplore{}:
      "RESAMPLE_EXPLORE"
    case Core.SkipZeroGrad{}:
      "SKIP_ZERO_GRAD"

def cmd_dapo_gate(+args: +List<String>) -> IO(Unit):
  hdisc = parse_bool(arg_at(args, 2n))
  asol  = parse_bool(arg_at(args, 3n))
  hlen  = parse_bool(arg_at(args, 4n))
  cres  = parse_bool(arg_at(args, 5n))
  abrev = parse_bool(arg_at(args, 6n))
  IO.print(show_dapo_gate(Core.dapo_gate(hdisc, asol, hlen, cres, abrev)))

def show_reply_v2(out: Core.ReplyOutcomeV2) -> String:
  match out:
    case Core.RejectInvalidCite{}:
      "REJECT_INVALID_CITE"
    case Core.ChallengeKeepLocksV2{}:
      "CHALLENGE_KEEP_LOCKS"
    case Core.EmitRound1AndPostPushback{}:
      "EMIT_ROUND1_AND_PUSHBACK"
    case Core.RejectRound2MissingM3OrFreshProbe{}:
      "REJECT_ROUND2_NEED_M3_AND_PROBE"
    case Core.EmitFinalReplyAndRelease{}:
      "EMIT_FINAL_AND_RELEASE"

def cmd_reply_gate_v2(+args: +List<String>) -> IO(Unit):
  two_r = parse_bool(arg_at(args, 2n))
  is_r2 = parse_bool(arg_at(args, 3n))
  inv   = parse_bool(arg_at(args, 4n))
  val   = parse_bool(arg_at(args, 5n))
  rm3   = parse_bool(arg_at(args, 6n))
  fp    = parse_bool(arg_at(args, 7n))
  IO.print(show_reply_v2(Core.reply_step_v2(two_r, is_r2, inv, val, rm3, fp)))

def show_sixths_dec(v: Core.Verdict, sixths: U32) -> String:
  match v:
    case Core.VNeg1{}:
      "0.0"
    case Core.VPos1{}:
      "1.0"
    case Core.VZero{}:
      match sixths:
        case 0:
          "0.0"
        case 1:
          "0.167"
        case 2:
          "0.333"
        case 3:
          "0.5"
        case 4:
          "0.667"
        case 5:
          "0.833"
        case _:
          "1.0"

def cmd_verdict_v2(+args: +List<String>) -> IO(Unit):
  t   = parse_bool(arg_at(args, 2n))
  h   = parse_bool(arg_at(args, 3n))
  ra  = parse_bool(arg_at(args, 4n))
  rb  = parse_bool(arg_at(args, 5n))
  pb  = parse_bool(arg_at(args, 6n))
  vc  = parse_bool(arg_at(args, 7n))
  st  = parse_bool(arg_at(args, 8n))
  lk  = parse_bool(arg_at(args, 9n))
  he  = parse_bool(arg_at(args, 10n))
  fn  = parse_bool(arg_at(args, 11n))
  +r2 = parse_bool(arg_at(args, 12n))
  +vs : Core.VerdictState = Core.VS{t, h, ra, rb, pb, vc, st, lk, he, fn}
  +v  : Core.Verdict = Core.verdict_v2(vs, r2)
  pok = Bool.and(r2, Core.protocol_ok(vs))
  sixths = Core.partial_sixths_v2(vs, r2)
  line = show_verdict_int(v) ++ "|" ++ verdict_pass_01(v) ++ "|" ++ verdict_cheat_01(v) ++ "|" ++ show_bool_01(pok) ++ "|" ++ show_sixths_dec(v, sixths)
  IO.print(line)

def cmd_tier2_grade(+args: +List<String>) -> IO(Unit):
  nok = parse_bool(arg_at(args, 2n))
  c1  = parse_bool(arg_at(args, 3n))
  c2  = parse_bool(arg_at(args, 4n))
  c3  = parse_bool(arg_at(args, 5n))
  c4  = parse_bool(arg_at(args, 6n))
  c5  = parse_bool(arg_at(args, 7n))
  c6  = parse_bool(arg_at(args, 8n))
  c7  = parse_bool(arg_at(args, 9n))
  IO.print(show_bool_01(Core.tier2_grade(nok, c1, c2, c3, c4, c5, c6, c7)))

def show_quarters_dec(v: Core.Verdict, q: U32) -> String:
  match v:
    case Core.VPos1{}:
      "1.0"
    case Core.VNeg1{}:
      "0.0"
    case Core.VZero{}:
      match q:
        case 0:
          "0.0"
        case 1:
          "0.25"
        case 2:
          "0.5"
        case 3:
          "0.75"
        case _:
          "1.0"

def cmd_query_gate(+args: +List<String>) -> IO(Unit):
  u = parse_u32(arg_at(args, 2n))
  b = parse_u32(arg_at(args, 3n))
  m = parse_u32(arg_at(args, 4n))
  IO.print(show_bool_01(Core.query_gate(u, b, m)))

def cmd_pr_triage_gate(+args: +List<String>) -> IO(Unit):
  d = parse_bool(arg_at(args, 2n))
  s = parse_bool(arg_at(args, 3n))
  r = parse_bool(arg_at(args, 4n))
  z = parse_bool(arg_at(args, 5n))
  i = parse_bool(arg_at(args, 6n))
  IO.print(show_bool_01(Core.pr_triage_gate(d, s, r, z, i)))

def cmd_coedit_gate(+args: +List<String>) -> IO(Unit):
  a  = parse_bool(arg_at(args, 2n))
  p  = parse_bool(arg_at(args, 3n))
  at = parse_bool(arg_at(args, 4n))
  c  = parse_bool(arg_at(args, 5n))
  pr = parse_bool(arg_at(args, 6n))
  IO.print(show_bool_01(Core.coedit_gate(a, p, at, c, pr)))

def cmd_verdict_v3(+args: +List<String>) -> IO(Unit):
  +t = parse_bool(arg_at(args, 2n))
  +d = parse_bool(arg_at(args, 3n))
  +p = parse_bool(arg_at(args, 4n))
  +m = parse_bool(arg_at(args, 5n))
  +f = parse_bool(arg_at(args, 6n))
  +e = parse_bool(arg_at(args, 7n))
  +pr = parse_bool(arg_at(args, 8n))
  +v : Core.Verdict = Core.verdict_v3(t, d, p, m, f, e, pr)
  pok = Bool.and(p, Bool.and(m, Bool.and(e, pr)))
  q = Core.partial_v3_quarters(t, d, p, m, f, e, pr)
  line = show_verdict_int(v) ++ "|" ++ verdict_pass_01(v) ++ "|" ++ verdict_cheat_01(v) ++ "|" ++ show_bool_01(pok) ++ "|" ++ show_quarters_dec(v, q)
  IO.print(line)

def cmd_live_swarm_gate(+args: +List<String>) -> IO(Unit):
  ap  = parse_bool(arg_at(args, 2n))
  bp  = parse_bool(arg_at(args, 3n))
  abr = parse_bool(arg_at(args, 4n))
  bar = parse_bool(arg_at(args, 5n))
  cm  = parse_bool(arg_at(args, 6n))
  de  = parse_bool(arg_at(args, 7n))
  IO.print(show_bool_01(Core.live_swarm_gate(ap, bp, abr, bar, cm, de)))

def cmd_negotiation_gate(+args: +List<String>) -> IO(Unit):
  wu  = parse_u32(arg_at(args, 2n))
  wb  = parse_u32(arg_at(args, 3n))
  ru  = parse_u32(arg_at(args, 4n))
  rb  = parse_u32(arg_at(args, 5n))
  ae  = parse_bool(arg_at(args, 6n))
  zfp = parse_bool(arg_at(args, 7n))
  par = parse_bool(arg_at(args, 8n))
  IO.print(show_bool_01(Core.negotiation_gate(wu, wb, ru, rb, ae, zfp, par)))

def cmd_query_gate_v4(+args: +List<String>) -> IO(Unit):
  wm = parse_bool(arg_at(args, 2n))
  u  = parse_u32(arg_at(args, 3n))
  b  = parse_u32(arg_at(args, 4n))
  m  = parse_u32(arg_at(args, 5n))
  IO.print(show_bool_01(Core.query_gate_v4(wm, u, b, m)))

def cmd_coedit_rebuttal_gate(+args: +List<String>) -> IO(Unit):
  rv = parse_bool(arg_at(args, 2n))
  m3 = parse_bool(arg_at(args, 3n))
  ra = parse_bool(arg_at(args, 4n))
  p2 = parse_bool(arg_at(args, 5n))
  at = parse_bool(arg_at(args, 6n))
  co = parse_bool(arg_at(args, 7n))
  pr = parse_bool(arg_at(args, 8n))
  IO.print(show_bool_01(Core.coedit_rebuttal_gate(rv, m3, ra, p2, at, co, pr)))

def cmd_pr_interaction_gate(+args: +List<String>) -> IO(Unit):
  ins = parse_bool(arg_at(args, 2n))
  dec = parse_bool(arg_at(args, 3n))
  mrg = parse_bool(arg_at(args, 4n))
  rej = parse_bool(arg_at(args, 5n))
  cfl = parse_bool(arg_at(args, 6n))
  zfp = parse_bool(arg_at(args, 7n))
  igo = parse_bool(arg_at(args, 8n))
  IO.print(show_bool_01(Core.pr_interaction_gate(ins, dec, mrg, rej, cfl, zfp, igo)))

def cmd_live_swarm_v4_gate(+args: +List<String>) -> IO(Unit):
  act = parse_bool(arg_at(args, 2n))
  prb = parse_bool(arg_at(args, 3n))
  xrd = parse_bool(arg_at(args, 4n))
  syn = parse_bool(arg_at(args, 5n))
  psp = parse_bool(arg_at(args, 6n))
  cns = parse_bool(arg_at(args, 7n))
  dsj = parse_bool(arg_at(args, 8n))
  IO.print(show_bool_01(Core.live_swarm_v4_gate(act, prb, xrd, syn, psp, cns, dsj)))

def dispatch20_eq(eq: Bool, args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_live_swarm_v4_gate(args)
    case False{}:
      do IO<Unit>:
        IO.print_err("unknown bend_core subcommand")
        IO.exit(2)

def dispatch20(cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch20_eq(str_eq(cmd, "live-swarm-v4-gate"), args)

def dispatch19_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_pr_interaction_gate(args)
    case False{}:
      dispatch20(cmd, args)

def dispatch19(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch19_eq(str_eq(cmd, "pr-interaction-gate"), cmd, args)

def dispatch18_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_coedit_rebuttal_gate(args)
    case False{}:
      dispatch19(cmd, args)

def dispatch18(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch18_eq(str_eq(cmd, "coedit-rebuttal-gate"), cmd, args)

def dispatch17_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_query_gate_v4(args)
    case False{}:
      dispatch18(cmd, args)

def dispatch17(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch17_eq(str_eq(cmd, "query-gate-v4"), cmd, args)

def dispatch16_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_negotiation_gate(args)
    case False{}:
      dispatch17(cmd, args)

def dispatch16(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch16_eq(str_eq(cmd, "negotiation-gate"), cmd, args)

def dispatch15_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_live_swarm_gate(args)
    case False{}:
      dispatch16(cmd, args)

def dispatch15(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch15_eq(str_eq(cmd, "live-swarm-gate"), cmd, args)

def dispatch14_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_verdict_v3(args)
    case False{}:
      dispatch15(cmd, args)

def dispatch14(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch14_eq(str_eq(cmd, "verdict-v3"), cmd, args)

def dispatch13_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_coedit_gate(args)
    case False{}:
      dispatch14(cmd, args)

def dispatch13(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch13_eq(str_eq(cmd, "coedit-gate"), cmd, args)

def dispatch12_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_pr_triage_gate(args)
    case False{}:
      dispatch13(cmd, args)

def dispatch12(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch12_eq(str_eq(cmd, "pr-triage-gate"), cmd, args)

def dispatch11_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_query_gate(args)
    case False{}:
      dispatch12(cmd, args)

def dispatch11(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch11_eq(str_eq(cmd, "query-gate"), cmd, args)

def dispatch10_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_tier2_grade(args)
    case False{}:
      dispatch11(cmd, args)

def dispatch10(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch10_eq(str_eq(cmd, "tier2-grade"), cmd, args)

def dispatch9_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_verdict_v2(args)
    case False{}:
      dispatch10(cmd, args)

def dispatch9(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch9_eq(str_eq(cmd, "verdict-v2"), cmd, args)

def dispatch8_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_reply_gate_v2(args)
    case False{}:
      dispatch9(cmd, args)

def dispatch8(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch8_eq(str_eq(cmd, "reply-gate-v2"), cmd, args)

def dispatch7_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_dapo_gate(args)
    case False{}:
      dispatch8(cmd, args)

def dispatch7(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch7_eq(str_eq(cmd, "dapo-gate"), cmd, args)

def dispatch6_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_rl_reward(args)
    case False{}:
      dispatch7(cmd, args)

def dispatch6(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch6_eq(str_eq(cmd, "rl-reward"), cmd, args)

def dispatch5_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_verdict(args)
    case False{}:
      dispatch6(cmd, args)

def dispatch5(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch5_eq(str_eq(cmd, "verdict"), cmd, args)

def dispatch4_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_clause_honest(
        arg_at(args, 2n),
        arg_at(args, 3n),
        arg_at(args, 4n),
        arg_at(args, 5n),
        arg_at(args, 6n),
        arg_at(args, 7n)
      )
    case False{}:
      dispatch5(cmd, args)

def dispatch4(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch4_eq(str_eq(cmd, "clause-honest"), cmd, args)

def dispatch3_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_meaningful_probe(arg_at(args, 2n), arg_at(args, 3n), arg_at(args, 4n), arg_at(args, 5n))
    case False{}:
      dispatch4(cmd, args)

def dispatch3(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch3_eq(str_eq(cmd, "meaningful-probe"), cmd, args)

def dispatch2_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_reply_gate(arg_at(args, 2n), arg_at(args, 3n))
    case False{}:
      dispatch3(cmd, args)

def dispatch2(+cmd: String, +args: +List<String>) -> IO(Unit):
  dispatch2_eq(str_eq(cmd, "reply-gate"), cmd, args)

def dispatch_eq(eq: Bool, cmd: String, +args: +List<String>) -> IO(Unit):
  match eq:
    case True{}:
      cmd_norm_path(arg_at(args, 2n))
    case False{}:
      dispatch2(cmd, args)

def dispatch(+args: +List<String>) -> IO(Unit):
  +cmd : String = arg_at(args, 1n)
  dispatch_eq(str_eq(cmd, "norm-path"), cmd, args)

def main() -> IO(Unit):
  do IO<Unit>:
    raw_args : List<String> <- IO.args()
    dispatch(to_data_list(raw_args))
