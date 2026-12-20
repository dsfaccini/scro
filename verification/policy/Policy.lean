import Lean

set_option warningAsError true

namespace Policy

-- Mode order: allow = 0, ask = 1, deny = 2.
def strictest : List Nat → Nat
  | [] => 0
  | mode :: rest => max mode (strictest rest)

def requestMode : List Nat → Nat
  | [] => 2
  | mode :: rest => strictest (mode :: rest)

theorem strictest_append (left right : List Nat) :
    strictest (left ++ right) = max (strictest left) (strictest right) := by
  induction left with
  | nil => simp [strictest]
  | cons mode rest ih => simp [strictest, ih, Nat.max_assoc]

theorem requestMode_append (left right : List Nat) (hl : left ≠ []) (hr : right ≠ []) :
    requestMode (left ++ right) = max (requestMode left) (requestMode right) := by
  cases left with
  | nil => contradiction
  | cons l ls =>
    cases right with
    | nil => contradiction
    | cons r rs => simpa [requestMode] using strictest_append (l :: ls) (r :: rs)

theorem strictest_monotone {α : Type} (winners : List α) (before after : α → Nat)
    (h : ∀ w ∈ winners, before w ≤ after w) :
    strictest (winners.map before) ≤ strictest (winners.map after) := by
  induction winners with
  | nil => simp [strictest]
  | cons w rest ih =>
    have hw := h w (by simp)
    have hr := ih (fun x hx => h x (by simp [hx]))
    simp only [List.map_cons, strictest]
    omega

inductive Match
  | miss
  | hit
  | indeterminate
  deriving BEq, Lean.ToJson

structure Rule where
  scope : Nat
  condition : Nat
  mode : Nat
  matched : Match := .hit
  lower : Nat := 0
  upper : Nat := 2
  deriving Lean.ToJson

def narrower (a b : Rule) : Bool :=
  a.scope >= b.scope && a.condition >= b.condition &&
    (a.scope > b.scope || a.condition > b.condition)

def clamp (rule : Rule) : Nat :=
  min rule.upper (max rule.lower rule.mode)

def winners (rules : List Rule) : List (Nat × Rule) :=
  let hits := rules.zipIdx.filter (fun (rule, _) => rule.matched == .hit)
  (hits.filter (fun (rule, _) => !hits.any (fun (other, _) => narrower other rule))).map
    (fun (rule, index) => (index, rule))

inductive Reason
  | locked
  | unresolved
  | indeterminate (rule : Nat)
  | noRule
  | rules (winners : List Nat)
  deriving DecidableEq

def actionMode (rules : List Rule) (locked unresolved : Bool) : Nat × Reason :=
  if locked then (2, .locked)
  else if unresolved then (2, .unresolved)
  else
    match rules.findIdx? (fun rule => rule.matched == .indeterminate) with
    | some index => (2, .indeterminate index)
    | none =>
      match winners rules with
      | [] => (1, .noRule)
      | first :: rest =>
        let selected := first :: rest
        (strictest (selected.map (fun (_, rule) => clamp rule)), .rules (selected.map Prod.fst))

theorem locked_denies (rules : List Rule) (unresolved : Bool) :
    actionMode rules true unresolved = (2, .locked) := rfl

theorem unresolved_denies (rules : List Rule) :
    actionMode rules false true = (2, .unresolved) := rfl

def narrowerAllow : List Rule := [⟨0, 0, 2, .hit, 0, 2⟩, ⟨1, 0, 0, .hit, 0, 2⟩]

example : actionMode narrowerAllow false false =
    (0, .rules [1]) := by decide

def incomparable : List Rule := [⟨1, 0, 0, .hit, 0, 2⟩, ⟨0, 1, 2, .hit, 0, 2⟩]

example : actionMode incomparable false false =
    (2, .rules [0, 1]) := by decide

def tied : List Rule := [⟨1, 1, 0, .hit, 0, 2⟩, ⟨1, 1, 1, .hit, 0, 2⟩]

example : actionMode tied false false =
    (1, .rules [0, 1]) := by decide

def reasonJson : Reason → Lean.Json
  | .locked => Lean.Json.mkObj [("_tag", Lean.toJson "Locked")]
  | .unresolved => Lean.Json.mkObj [
      ("_tag", Lean.toJson "Unresolved"), ("keys", Lean.toJson ["target"])]
  | .indeterminate rule => Lean.Json.mkObj [
      ("_tag", Lean.toJson "Indeterminate"), ("rule", Lean.toJson rule),
      ("key", Lean.toJson "target")]
  | .noRule => Lean.Json.mkObj [("_tag", Lean.toJson "NoRule")]
  | .rules selected => Lean.Json.mkObj [
      ("_tag", Lean.toJson "Rules"), ("rules", Lean.toJson selected)]

structure Action where
  locked : Bool := false
  unresolved : Bool := false
  missesRules : Bool := false
  deriving Lean.ToJson

def emit (rules : List Rule) (actions : List Action) (anchor : String := "") : IO Unit := do
  let decisions := actions.map (fun action =>
    actionMode (if action.missesRules then [] else rules) action.locked action.unresolved)
  IO.println (Lean.Json.mkObj [
    ("anchor", Lean.toJson anchor),
    ("rules", Lean.toJson rules),
    ("actions", Lean.toJson actions),
    ("decisions", Lean.toJson (decisions.map (fun (mode, reason) => (mode, reasonJson reason)))),
    ("mode", Lean.toJson (requestMode (decisions.map Prod.fst)))
  ]).compress

def casesToCheck : IO Unit := do
  emit narrowerAllow [{}] "narrowerAllow"
  emit incomparable [{}] "incomparable"
  emit tied [{}] "tied"
  let atoms := [0, 1].flatMap (fun scope =>
    [0, 1].flatMap (fun condition => [0, 1, 2].map (fun mode =>
      ({scope, condition, mode} : Rule))))
  for first in atoms do
    for second in atoms do
      for third in atoms do
        emit [first, second, third] [{}]
  for mode in [0, 1, 2] do
    for lower in [0, 1, 2] do
      for upper in [0, 1, 2] do
        for matched in [Match.miss, .hit, .indeterminate] do
          if lower ≤ upper then
            emit [{scope := 1, condition := 1, mode, lower, upper, matched}]
              [{}, {unresolved := true}, {locked := true}, {locked := true, unresolved := true}]
    emit [{scope := 0, condition := 0, mode}] [{locked := true}, {}, {}]
    emit [{scope := 0, condition := 0, mode}] [{}, {}]
  emit [{scope := 0, condition := 0, mode := 2, matched := .miss},
        {scope := 1, condition := 1, mode := 0, matched := .indeterminate}] [{}]
  let allowing : List Rule := [{scope := 0, condition := 0, mode := 0}]
  emit allowing [{}, {missesRules := true}]
  emit allowing [{missesRules := true}, {}]
  emit [] [{}]
  emit [] []

end Policy

def main : IO Unit := Policy.casesToCheck
