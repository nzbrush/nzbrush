module
prelude
public import Trusted.MirSemantics

@[expose] public section
namespace Spec
open Trusted.MirAst Trusted.MirSemantics

-- true selects the first reply. Preserve the first retryable signal.
-- With two permanent failures, the original is first iff the copy is second.
def preferFirst (a b copySecond : Bool) : Bool :=
  match a, b with
  | true, _ => true
  | false, true => false
  | false, false => copySecond

def call (a b copySecond : Bool) : Query :=
  { args := [.bool a, .bool b, .bool copySecond] }

def expected (a b copySecond : Bool) : TerminalOut :=
  .returned ⟨.bool (preferFirst a b copySecond), ⟨[]⟩⟩

noncomputable def contract (p : Program) (a b copySecond : Bool) : Prop :=
  let entry := entryProgForBody p 0
  let q := call a b copySecond
  let result := expected a b copySecond
  SatisfiesPost entry q (fun out => out = result) ∧
    (¬ Diverges entry q) ∧ Behavior entry q result

noncomputable def specs : Specs :=
  ⟨fun _ _ => True, fun p => ∀ a b c : Bool, contract p a b c⟩
end Spec
end
