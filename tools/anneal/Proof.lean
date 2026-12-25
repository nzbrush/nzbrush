-- Copyright 2026 The Fuchsia Authors
--
-- Licensed under a BSD-style license <LICENSE-BSD>, Apache License, Version 2.0
-- <LICENSE-APACHE or https://www.apache.org/licenses/LICENSE-2.0>, or the MIT
-- license <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your option.
-- This file may not be copied, modified, or distributed except according to
-- those terms.

-- Adapted from Google Anneal's scalar starter, cargo-anneal 0.2.0-alpha.19.
module
prelude
public import Expected
import Anneal.MirWp

namespace Proof
open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp

theorem selection (a b c : Bool) : Spec.contract Captured.program a b c := by
  have run : execProg (entryProgForBody Captured.program 0) 40 (Spec.call a b c)
      (fun out => out = Spec.expected a b c) := by
    cases a <;> cases b <;> cases c <;> rfl
  have ⟨post, terminates, out, returned, result⟩ :=
    wellFormed_and_spec_of_wp (entryProgForBody Captured.program 0)
      (Spec.call a b c) 40 (fun out => out = Spec.expected a b c)
      (wpProg_of_execProg run)
  exact ⟨post, terminates, result ▸ returned⟩

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, selection⟩
  intro id body found
  cases id with
  | zero =>
    have same : Captured.program.bodies[0] = body := Option.some.inj found
    subst body
    refine ⟨found, rfl, ?_⟩
    intro args valid _
    change checkArgsMatch args [.bool, .bool, .bool] = true at valid
    let ⟨x, xs, hxArgs, hx, hxs⟩ := checkArgsMatch_cons_iff.mp valid
    let ⟨y, ys, hyArgs, hy, hys⟩ := checkArgsMatch_cons_iff.mp hxs
    let ⟨z, zs, hzArgs, hz, hzs⟩ := checkArgsMatch_cons_iff.mp hys
    have empty := checkArgsMatch_nil_iff.mp hzs
    let ⟨a, hxBool⟩ := checkVal_bool_iff.mp hx
    let ⟨b, hyBool⟩ := checkVal_bool_iff.mp hy
    let ⟨c, hzBool⟩ := checkVal_bool_iff.mp hz
    subst args
    subst xs
    subst ys
    subst zs
    subst x
    subst y
    subst z
    exact (selection a b c).1.1
  | succ id => cases found
end Proof
