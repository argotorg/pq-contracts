import FeSphincs.Wire

/-! # From the receiver's guards to the exact canonical layout

The general-purpose decoder bounds all three length words and payloads
before the receiver checks lengths, positions and padding. The offset
equalities below are injective even for wrapping UInt256 addition.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach
namespace FeSphincs
open LeanSphincs

def argPos (cd : ByteArray) (p : ℕ) : UInt256 :=
  UInt256.ofNat 32 + (UInt256.ofNat 4 + readW cd p)

def argLen (cd : ByteArray) (p : ℕ) : UInt256 :=
  readW cd (UInt256.ofNat 4 + readW cd p).toNat

def badHead (cd : ByteArray) (p : ℕ) : UInt256 :=
  UInt256.gt (readW cd p) (UInt256.sub (UInt256.ofNat cd.size) (UInt256.ofNat 36))

def badTail (cd : ByteArray) (p : ℕ) : UInt256 :=
  UInt256.gt (argLen cd p) (UInt256.sub (UInt256.ofNat cd.size) (argPos cd p))

def different (a b : UInt256) := UInt256.isZero (UInt256.eq a b)

theorem different_eq (a b : UInt256) : different a b = UInt256.ofNat 0 ↔ a = b := by
  have he := not_congr (u256_isZero_ne_zero (UInt256.eq a b))
  exact not_not.symm.trans (he.trans (u256_eq_ne_zero a b))

theorem off_inj (a b : UInt256)
    (h : UInt256.ofNat 32 + (UInt256.ofNat 4 + a) = UInt256.ofNat 32 + (UInt256.ofNat 4 + b)) :
    a = b := by
  have h' := congrArg UInt256.toNat h
  have ha := a.val.isLt
  have hb := b.val.isLt
  change a.toNat < UInt256.size at ha
  change b.toNat < UInt256.size at hb
  apply u256_ext
  simp only [uadd_toNat, show (UInt256.ofNat 32).toNat = 32 from rfl,
    show (UInt256.ofNat 4).toNat = 4 from rfl] at h'
  unfold UInt256.size at ha hb h'
  omega

structure Guards (ee : ExecutionEnv) : Prop where
  sel : UInt256.eq (UInt256.ofNat 3733934241) (UInt256.shiftRight (readW ee.calldata 0) (UInt256.ofNat 224)) ≠ UInt256.ofNat 0
  value : ee.weiValue = UInt256.ofNat 0
  head : UInt256.lt (UInt256.ofNat ee.calldata.size) (UInt256.ofNat 100) = UInt256.ofNat 0
  kHead : badHead ee.calldata 4 = UInt256.ofNat 0
  kTail : badTail ee.calldata 4 = UInt256.ofNat 0
  mHead : badHead ee.calldata 36 = UInt256.ofNat 0
  mTail : badTail ee.calldata 36 = UInt256.ofNat 0
  sHead : badHead ee.calldata 68 = UInt256.ofNat 0
  sTail : badTail ee.calldata 68 = UInt256.ofNat 0
  kLen : different (UInt256.ofNat 40) (argLen ee.calldata 4) = UInt256.ofNat 0
  kPos : different (argPos ee.calldata 4) (UInt256.ofNat 132) = UInt256.ofNat 0
  kPad : UInt256.shiftRight (readW ee.calldata 172) (UInt256.ofNat 64) = UInt256.ofNat 0
  mLen : different (UInt256.ofNat 40) (argLen ee.calldata 36) = UInt256.ofNat 0
  mPos : different (argPos ee.calldata 36) (UInt256.ofNat 228) = UInt256.ofNat 0
  mPad : UInt256.shiftRight (readW ee.calldata 268) (UInt256.ofNat 64) = UInt256.ofNat 0
  sLen : different (UInt256.ofNat 6772) (argLen ee.calldata 68) = UInt256.ofNat 0
  sPos : different (argPos ee.calldata 68) (UInt256.ofNat 324) = UInt256.ofNat 0
  sPad : UInt256.shiftRight (readW ee.calldata 7096) (UInt256.ofNat 160) = UInt256.ofNat 0
  size : different (UInt256.ofNat 7108) (UInt256.ofNat ee.calldata.size) = UInt256.ofNat 0

theorem guards_of_canonical {ee : ExecutionEnv} (h : ee.weiValue.toNat = 0 ∧ Canonical ee.calldata) :
    Guards ee := by
  have h' := (canonical_iff _).mp h.2
  refine ⟨(u256_eq_ne_zero _ _).mpr h'.sel.symm, u256_ext h.1, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_,
    h'.kPad, ?_, ?_, h'.mPad, ?_, ?_, h'.sPad, ?_⟩
  · rw [h'.size]; decide
  · rw [badHead, h'.kOff, h'.size]; decide
  · rw [badTail, argPos, argLen, h'.kOff, h'.size,
      show (UInt256.ofNat 4 + UInt256.ofNat 96).toNat = 100 from rfl, h'.kLen]; decide
  · rw [badHead, h'.mOff, h'.size]; decide
  · rw [badTail, argPos, argLen, h'.mOff, h'.size,
      show (UInt256.ofNat 4 + UInt256.ofNat 192).toNat = 196 from rfl, h'.mLen]; decide
  · rw [badHead, h'.sOff, h'.size]; decide
  · rw [badTail, argPos, argLen, h'.sOff, h'.size,
      show (UInt256.ofNat 4 + UInt256.ofNat 288).toNat = 292 from rfl, h'.sLen]; decide
  · rw [different_eq, argLen, h'.kOff, show (UInt256.ofNat 4 + UInt256.ofNat 96).toNat = 100 from rfl, h'.kLen]
  · rw [different_eq, argPos, h'.kOff]; rfl
  · rw [different_eq, argLen, h'.mOff, show (UInt256.ofNat 4 + UInt256.ofNat 192).toNat = 196 from rfl, h'.mLen]
  · rw [different_eq, argPos, h'.mOff]; rfl
  · rw [different_eq, argLen, h'.sOff, show (UInt256.ofNat 4 + UInt256.ofNat 288).toNat = 292 from rfl, h'.sLen]
  · rw [different_eq, argPos, h'.sOff]; rfl
  · rw [different_eq, h'.size]

theorem canonical_of_guards {ee : ExecutionEnv} (hs : ee.calldata.size < 2 ^ 256) (h : Guards ee) :
    ee.weiValue.toNat = 0 ∧ Canonical ee.calldata := by
  have hk := off_inj (readW ee.calldata 4) (UInt256.ofNat 96) ((different_eq _ _).mp h.kPos)
  have hm := off_inj (readW ee.calldata 36) (UInt256.ofNat 192) ((different_eq _ _).mp h.mPos)
  have hsig := off_inj (readW ee.calldata 68) (UInt256.ofNat 288) ((different_eq _ _).mp h.sPos)
  refine ⟨by rw [h.value]; rfl, (canonical_iff _).mpr
    ⟨?_, ((u256_eq_ne_zero _ _).mp h.sel).symm, hk, hm, hsig, ?_, h.kPad, ?_, h.mPad, ?_, h.sPad⟩⟩
  · rw [← lit_toNat ee.calldata.size hs, ← (different_eq _ _).mp h.size]; rfl
  · have e := ((different_eq _ _).mp h.kLen).symm
    rw [argLen, hk] at e
    exact e
  · have e := ((different_eq _ _).mp h.mLen).symm
    rw [argLen, hm] at e
    exact e
  · have e := ((different_eq _ _).mp h.sLen).symm
    rw [argLen, hsig] at e
    exact e

end FeSphincs
