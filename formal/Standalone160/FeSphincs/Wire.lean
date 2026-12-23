import FeSphincs.Digest

/-! # The standalone verify(bytes,bytes,bytes) ABI

A canonical message has a unique wire representation. The characterization
below is in terms of the encoder, separate from the guards in the EVM.
Lengths of the arguments are in bytes, offsets are relative to the start
of the argument tuple, and all three padding regions are zero.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs
open LeanSphincs leanSphincs leanSphincs.Spec
open LeanSphincs.Call (bytesAt)

set_option maxRecDepth 100000

def selector : Bytes := [0xde, 0x8f, 0x50, 0xa1]

/-- The ABI encoder restricted to the 40, 40 and 6772 byte parameter sizes. -/
def encodeCall (pk msg sig : Bytes) : ByteArray :=
  ⟨(selector ++ be 32 96 ++ be 32 192 ++ be 32 288 ++
    be 32 40 ++ pk ++ List.replicate 24 0 ++
    be 32 40 ++ msg ++ List.replicate 24 0 ++
    be 32 6772 ++ sig ++ List.replicate 12 0).toArray⟩

def keyAt (cd : ByteArray) := bytesAt cd 132 40
def messageAt (cd : ByteArray) := bytesAt cd 228 40
def signatureAt (cd : ByteArray) := bytesAt cd 324 6772

/-- Re-encoding drops gaps and trailing data, writes the selector, heads,
lengths and padding, and leaves just the three payloads unconstrained. -/
def Canonical (cd : ByteArray) : Prop :=
  cd = encodeCall (keyAt cd) (messageAt cd) (signatureAt cd)

instance (cd : ByteArray) : Decidable (Canonical cd) := by unfold Canonical; infer_instance

theorem slice_len (cd : ByteArray) (i n : ℕ) : (bytesAt cd i n).length = n := by simp [bytesAt]

theorem slice_split (cd : ByteArray) (i n m : ℕ) :
    bytesAt cd i (n + m) = bytesAt cd i n ++ bytesAt cd (i + n) m := by
  simp only [bytesAt, List.range_add, List.map_append, List.map_map]
  congr 1
  apply List.map_congr_left
  intro k _
  simp [Nat.add_assoc]

theorem slice_all (cd : ByteArray) : bytesAt cd 0 cd.size = cd.data.toList := by
  apply List.ext_getElem (by simp [bytesAt])
  intro k hk hk'
  simp [bytesAt, Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem (show k < cd.data.size by simpa using hk')]

theorem word_slice (cd : ByteArray) (p w : ℕ) (hw : w < 2 ^ 256) :
    readW cd p = UInt256.ofNat w ↔ bytesAt cd p 32 = be 32 w := by
  have eq : (readW cd p).toNat = Spec.toNat (bytesAt cd p 32) := cdw_toNat _ _
  have e : Spec.toNat (be 32 w) = w := by rw [toNat_be, Nat.mod_eq_of_lt (by norm_num at hw ⊢; omega)]
  constructor
  · intro h
    exact toNat_inj (by rw [slice_len, be_length]) (by rw [← eq, h, lit_toNat w hw, e])
  · intro h
    exact u256_ext (by rw [eq, h, e, lit_toNat w hw])

theorem prefix_slice (cd : ByteArray) (p k shift : ℕ) (b : Bytes)
    (hl : b.length = k) (hk : 0 < k) (hk' : k ≤ 32) (hs : shift = 8 * (32 - k)) :
    UInt256.shiftRight (readW cd p) (UInt256.ofNat shift) = UInt256.ofNat (Spec.toNat b) ↔ bytesAt cd p k = b := by
  have he : (readW cd p).toNat / 256 ^ (32 - k) = Spec.toNat (bytesAt cd p k) := by
    have hm := toNat_div_eq (readW cd p) (bytesAt cd p k) k hk' (by rw [slice_len]) (fun j hj => by
      rw [getD_bytesAt _ _ _ _ hj, readW, wbyte_calldataload _ _ _ (by omega)])
    rwa [List.take_of_length_le (by rw [slice_len])] at hm
  have hb : Spec.toNat b < 2 ^ 256 := by
    have hh := toNat_lt b
    rw [hl, show (256 : ℕ) = 2 ^ 8 by decide, ← pow_mul] at hh
    exact lt_of_lt_of_le hh (Nat.pow_le_pow_right (by decide) (by omega))
  have heq : (UInt256.shiftRight (readW cd p) (UInt256.ofNat shift)).toNat = Spec.toNat (bytesAt cd p k) := by
    rw [shiftRight_toNat _ _ (by omega), hs, pow_mul, ← he]
    rfl
  constructor
  · intro h
    exact toNat_inj (by rw [slice_len, hl]) (by rw [← heq, h, lit_toNat _ hb])
  · intro h
    exact u256_ext (by rw [heq, h, lit_toNat _ hb])

/-- The fields of the ABI header and the three padding regions as they
are read by the EVM. -/
structure Header (cd : ByteArray) : Prop where
  size : cd.size = 7108
  sel : UInt256.shiftRight (readW cd 0) (UInt256.ofNat 224) = UInt256.ofNat 3733934241
  kOff : readW cd 4 = UInt256.ofNat 96
  mOff : readW cd 36 = UInt256.ofNat 192
  sOff : readW cd 68 = UInt256.ofNat 288
  kLen : readW cd 100 = UInt256.ofNat 40
  kPad : UInt256.shiftRight (readW cd 172) (UInt256.ofNat 64) = UInt256.ofNat 0
  mLen : readW cd 196 = UInt256.ofNat 40
  mPad : UInt256.shiftRight (readW cd 268) (UInt256.ofNat 64) = UInt256.ofNat 0
  sLen : readW cd 292 = UInt256.ofNat 6772
  sPad : UInt256.shiftRight (readW cd 7096) (UInt256.ofNat 160) = UInt256.ofNat 0

/-- All non-payload slices in wire order. -/
structure FixedBytes (cd : ByteArray) : Prop where
  size : cd.size = 7108
  sel : bytesAt cd 0 4 = selector
  kOff : bytesAt cd 4 32 = be 32 96
  mOff : bytesAt cd 36 32 = be 32 192
  sOff : bytesAt cd 68 32 = be 32 288
  kLen : bytesAt cd 100 32 = be 32 40
  kPad : bytesAt cd 172 24 = List.replicate 24 0
  mLen : bytesAt cd 196 32 = be 32 40
  mPad : bytesAt cd 268 24 = List.replicate 24 0
  sLen : bytesAt cd 292 32 = be 32 6772
  sPad : bytesAt cd 7096 12 = List.replicate 12 0

theorem header_iff_fixed (cd : ByteArray) : Header cd ↔ FixedBytes cd := by
  have sel := prefix_slice cd 0 4 224 selector rfl (by decide) (by decide) rfl
  have kp := prefix_slice cd 172 24 64 (List.replicate 24 0) rfl (by decide) (by decide) rfl
  have mp := prefix_slice cd 268 24 64 (List.replicate 24 0) rfl (by decide) (by decide) rfl
  have sp := prefix_slice cd 7096 12 160 (List.replicate 12 0) rfl (by decide) (by decide) rfl
  have ko := word_slice cd 4 96 (by decide)
  have mo := word_slice cd 36 192 (by decide)
  have so := word_slice cd 68 288 (by decide)
  have kl := word_slice cd 100 40 (by decide)
  have ml := word_slice cd 196 40 (by decide)
  have sl := word_slice cd 292 6772 (by decide)
  exact ⟨fun h => ⟨h.size, sel.mp h.sel, ko.mp h.kOff, mo.mp h.mOff, so.mp h.sOff,
      kl.mp h.kLen, kp.mp h.kPad, ml.mp h.mLen, mp.mp h.mPad, sl.mp h.sLen, sp.mp h.sPad⟩,
    fun h => ⟨h.size, sel.mpr h.sel, ko.mpr h.kOff, mo.mpr h.mOff, so.mpr h.sOff,
      kl.mpr h.kLen, kp.mpr h.kPad, ml.mpr h.mLen, mp.mpr h.mPad, sl.mpr h.sLen, sp.mpr h.sPad⟩⟩

theorem slice_eq {cd : ByteArray} {x y : Bytes} (i n j tail total : ℕ) (h : x.length = n)
    (ht : total = n + tail) (hj : j = i + n) :
    bytesAt cd i total = x ++ y ↔ bytesAt cd i n = x ∧ bytesAt cd j tail = y := by
  subst ht hj
  rw [slice_split]
  exact ⟨fun e => List.append_inj e (by rw [slice_len, h]), fun ⟨e₁,e₂⟩ => by rw [e₁, e₂]⟩

theorem encoded_size {pk msg sig : Bytes} (hk : pk.length = 40) (hm : msg.length = 40)
    (hs : sig.length = 6772) : (encodeCall pk msg sig).size = 7108 := by
  rw [← ByteArray.size_data]
  simp [encodeCall, selector, hk, hm, hs, be_length]

theorem encoded_iff (cd : ByteArray) {pk msg sig : Bytes} (hk : pk.length = 40) (hm : msg.length = 40)
    (hs : sig.length = 6772) :
    cd = encodeCall pk msg sig ↔ FixedBytes cd ∧ keyAt cd = pk ∧ messageAt cd = msg ∧ signatureAt cd = sig := by
  have e : cd = encodeCall pk msg sig ↔ cd.size = 7108 ∧ bytesAt cd 0 7108 = (encodeCall pk msg sig).data.toList := by
    constructor
    · rintro rfl
      exact ⟨encoded_size hk hm hs, by rw [← encoded_size hk hm hs, slice_all]⟩
    · rintro ⟨hz, h⟩
      rw [← hz, slice_all, Array.toList_inj] at h
      exact ByteArray.ext h
  rw [e]
  simp only [encodeCall, List.toList_toArray, List.append_assoc]
  rw [slice_eq 0 4 4 7104 7108 (x := selector) rfl rfl rfl,
    slice_eq 4 32 36 7072 7104 (be_length 32 96) rfl rfl,
    slice_eq 36 32 68 7040 7072 (be_length 32 192) rfl rfl,
    slice_eq 68 32 100 7008 7040 (be_length 32 288) rfl rfl,
    slice_eq 100 32 132 6976 7008 (be_length 32 40) rfl rfl,
    slice_eq 132 40 172 6936 6976 hk rfl rfl,
    slice_eq 172 24 196 6912 6936 (x := List.replicate 24 0) List.length_replicate rfl rfl,
    slice_eq 196 32 228 6880 6912 (be_length 32 40) rfl rfl,
    slice_eq 228 40 268 6840 6880 hm rfl rfl,
    slice_eq 268 24 292 6816 6840 (x := List.replicate 24 0) List.length_replicate rfl rfl,
    slice_eq 292 32 324 6784 6816 (be_length 32 6772) rfl rfl,
    slice_eq 324 6772 7096 12 6784 hs rfl rfl]
  constructor
  · rintro ⟨sz, sel, ko, mo, so, kl, k, kp, ml, m, mp, sl, s, sp⟩
    exact ⟨⟨sz, sel, ko, mo, so, kl, kp, ml, mp, sl, sp⟩, k, m, s⟩
  · rintro ⟨⟨sz, sel, ko, mo, so, kl, kp, ml, mp, sl, sp⟩, k, m, s⟩
    exact ⟨sz, sel, ko, mo, so, kl, k, kp, ml, m, mp, sl, s, sp⟩

theorem canonical_iff (cd : ByteArray) : Canonical cd ↔ Header cd := by
  rw [Canonical, header_iff_fixed, keyAt, messageAt, signatureAt, encoded_iff cd (slice_len cd 132 40) (slice_len cd 228 40) (slice_len cd 324 6772)]
  exact ⟨And.left, fun h => ⟨h, rfl, rfl, rfl⟩⟩

theorem canonical_encode {pk msg sig : Bytes} (hk : pk.length = 40) (hm : msg.length = 40) (hs : sig.length = 6772) :
    Canonical (encodeCall pk msg sig) := by
  rw [canonical_iff, header_iff_fixed]
  exact ((encoded_iff _ hk hm hs).mp rfl).1

theorem canonical_iff_exists (cd : ByteArray) : Canonical cd ↔
    ∃ pk msg sig : Bytes, pk.length = 40 ∧ msg.length = 40 ∧ sig.length = 6772 ∧ cd = encodeCall pk msg sig := by
  refine ⟨fun h => ⟨_, _, _, slice_len cd 132 40, slice_len cd 228 40, slice_len cd 324 6772, h⟩, ?_⟩
  rintro ⟨pk, msg, sig, hk, hm, hs, rfl⟩
  exact canonical_encode hk hm hs

theorem header_inputs {cd : ByteArray} (h : Header cd) :
    Inputs cd (bytesAt cd 132 32) (bytesAt cd 152 32) (messageAt cd) (signatureAt cd) := by
  have wb (p : ℕ) : wb32 (readW cd p) (bytesAt cd p 32) :=
    ⟨slice_len _ _ _, fun j hj => by
      rw [readW, wbyte_calldataload _ _ _ hj, getD_bytesAt _ _ _ _ hj, UInt8.ofNat_toNat]⟩
  have mb' (p n : ℕ) : memHas cd p (bytesAt cd p n) := by
    intro i hi
    rw [getD_bytesAt _ _ _ _ (by rwa [slice_len] at hi)]
  exact ⟨wb 132, wb 152, mb' _ _, slice_len _ _ _, mb' _ _, slice_len _ _ _, h.size⟩

theorem keyAt_eq (cd : ByteArray) :
    keyAt cd = (bytesAt cd 132 32).take 20 ++ (bytesAt cd 152 32).take 20 := by
  have take (p : ℕ) : (bytesAt cd p 32).take 20 = bytesAt cd p 20 := by
    rw [show (32 : ℕ) = 20 + 12 from rfl, slice_split, List.take_append_of_le_length (by rw [slice_len]),
        List.take_of_length_le (by rw [slice_len])]
  rw [take, take, keyAt, show (40 : ℕ) = 20 + 20 from rfl, slice_split]

end FeSphincs
