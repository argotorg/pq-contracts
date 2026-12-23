import FeSphincs.Verified

/-! # Dependency check

These checks fail the build on an additional axiom, including `sorryAx`
or a trusted native reduction. The executable specification has no choice.
-/

/-- info: 'leanSphincs.Spec.verify' depends on axioms: [propext, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms leanSphincs.Spec.verify

/-- info: 'FeSphincs.selector_eq' depends on axioms: [propext, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.selector_eq

/-- info: 'FeSphincs.creation_deploys' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.creation_deploys

/-- info: 'FeSphincs.Deploys.exact_run' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.Deploys.exact_run

/-- info: 'FeSphincs.runtime_refines' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.runtime_refines

/-- info: 'FeSphincs.canonical_iff_exists' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.canonical_iff_exists

/-- info: 'FeSphincs.feBytecode_verify' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.feBytecode_verify

/-- info: 'FeSphincs.Refines.feBytecode_revert' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.Refines.feBytecode_revert

/-- info: 'FeSphincs.profiles_agree' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.profiles_agree

/-- info: 'FeSphincs.Refines.fe_equiv_solidity' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms FeSphincs.Refines.fe_equiv_solidity
