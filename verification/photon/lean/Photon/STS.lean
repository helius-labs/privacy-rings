/-!
# Labeled State Transition Systems (STS)

Follows Section 4 (Listing 1) of *Lean Mean Tracing Machines* (Howard et al.,
arXiv:2612.24719v1): an executable labeled state transition system with an
initial-state predicate, a deterministic partial transition function returning
`none` for disabled actions, inductive reachability, and multi-step execution.
-/

namespace Photon

structure STS where
  State : Type
  Action : Type
  init : State → Prop
  next : State → Action → Option State

inductive Reachable (sys : STS) : sys.State → Prop where
  | initial {s : sys.State} : sys.init s → Reachable sys s
  | step {s t : sys.State} {a : sys.Action} :
      Reachable sys s → sys.next s a = some t → Reachable sys t

/-- Execute a finite sequence of actions deterministically. -/
def STS.run (sys : STS) (s : sys.State) : List sys.Action → Option sys.State
  | [] => some s
  | a :: as =>
      match sys.next s a with
      | none => none
      | some s' => sys.run s' as

theorem STS.run_nil (sys : STS) (s : sys.State) :
    sys.run s [] = some s := rfl

theorem STS.run_cons (sys : STS) (s : sys.State) (a : sys.Action) (as : List sys.Action) :
    sys.run s (a :: as) = (sys.next s a).bind (fun s' => sys.run s' as) := by
  simp [STS.run]
  cases sys.next s a <;> rfl

theorem STS.run_append (sys : STS) (s : sys.State) (xs ys : List sys.Action) :
    sys.run s (xs ++ ys) = (sys.run s xs).bind (fun s' => sys.run s' ys) := by
  induction xs generalizing s with
  | nil => simp [STS.run]
  | cons a as ih =>
      simp [STS.run]
      cases h : sys.next s a with
      | none => rfl
      | some s' => exact ih s'

theorem Reachable.of_run {sys : STS} {s t : sys.State} {as : List sys.Action}
    (hs : Reachable sys s) (hrun : sys.run s as = some t) :
    Reachable sys t := by
  induction as generalizing s with
  | nil =>
      simp [STS.run] at hrun
      subst hrun
      exact hs
  | cons a as ih =>
      simp [STS.run] at hrun
      cases hnext : sys.next s a with
      | none => rw [hnext] at hrun; cases hrun
      | some s' =>
          rw [hnext] at hrun
          exact ih (Reachable.step hs hnext) hrun

end Photon
