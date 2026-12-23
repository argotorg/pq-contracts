import FeSphincs.Iface

/-!
# The layers of the canonical body: what the code computes

One level of an unrolled Merkle path (`lvl`), the address words of a tree (`adrTree`, `adrTop`) and
of the one-time signature (`adrWots`), the memory of the next call of the routine (`enc_sem`) and
the comparison with the root (`cmp_root`).
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs.Lay

open LeanSphincs leanSphincs leanSphincs.Spec


/-! ### Words -/

theorem sr (a : UInt256) (k : ℕ) (hk : k < 256) :
    (UInt256.shiftRight a (UInt256.ofNat k)).toNat = a.toNat / 2 ^ k := shiftRight_toNat a k hk

theorem sl (a : UInt256) (k : ℕ) (hk : k < 256) (h : a.toNat * 2 ^ k < 2 ^ 256) :
    (UInt256.shiftLeft a (UInt256.ofNat k)).toNat = a.toNat * 2 ^ k := by
  rw [shiftLeft_toNat a k hk, Nat.mod_eq_of_lt h]

theorem bitL (a : UInt256) : (UInt256.land a (UInt256.ofNat 1)).toNat = a.toNat % 2 := by
  rw [uland_toNat, show (UInt256.ofNat 1).toNat = 1 from rfl, Nat.and_one_is_mod]

theorem bitR (a : UInt256) : (UInt256.land (UInt256.ofNat 1) a).toNat = a.toNat % 2 := by
  rw [uland_toNat, show (UInt256.ofNat 1).toNat = 1 from rfl, Nat.and_comm, Nat.and_one_is_mod]

/-- The slot of a node, by its bit. -/
theorem slot {b : UInt256} {n : ℕ} (hb : b.toNat = n) (hn : n < 2) :
    UInt256.byteAt b SLW = if n = 0 then UInt256.ofNat 42 else UInt256.ofNat 62 := by
  have hb' : b = UInt256.ofNat n := u256_ext (by rw [hb, lit_toNat n (by omega)])
  subst hb'
  interval_cases n <;> decide +kernel

/-! ### Address words -/

theorem pbase_toNat {pb : UInt256} {P : Bytes} (h : PBase pb P) :
    pb.toNat = Spec.toNat (P.drop 10) * 2 ^ 176 := by
  rw [toNat_of_wb32 h, toNat_app]
  have : Spec.toNat (List.replicate 22 (0 : UInt8)) = 0 := by decide
  rw [this, List.length_replicate]; norm_num

/-- The number of the address word of a tree, without height and index. -/
def baseN (P : Bytes) (layer tree : ℕ) : ℕ :=
  Spec.toNat (P.drop 10) * 2 ^ 176 + layer * 2 ^ 168 + tree * 2 ^ 104 + 2 * 2 ^ 96

theorem baseN_wb32 {w : UInt256} {P : Bytes} {layer tree z i : ℕ} (hP : P.length = 20) (hl : layer < 2 ^ 8)
    (ht : tree < 2 ^ 64) (hz : z < 2 ^ 32) (hi : i < 2 ^ 32) (hw : w.toNat = baseN P layer tree + z * 2 ^ 32 + i) :
    wb32 w (P.drop 10 ++ adrs layer tree TREE 0 z i) := by
  refine wb32_of_toNat (by simp [hP, adrs_length]) ?_
  rw [adrs_toNat _ _ _ _ _ _ _ hl ht (by norm_num [TREE]) (by norm_num) hz hi, hw]
  simp [baseN, TREE]

/-- The address word of level `z`: the index, then the base with the height. -/
theorem adrTree {a B : UInt256} {P : Bytes} {layer tree z i c : ℕ} (hP : P.length = 20) (hl : layer < 2 ^ 8)
    (ht : tree < 2 ^ 64) (hB : B.toNat = baseN P layer tree) (hc : c = z * 2 ^ 32) (hz : z < 2 ^ 8)
    (ha : a.toNat = i) (hi : i < 2 ^ 32) :
    wb32 (UInt256.lor a (UInt256.lor B (UInt256.ofNat c))) (P.drop 10 ++ adrs layer tree TREE 0 z i) := by
  subst hc
  refine baseN_wb32 hP hl ht (by omega) hi ?_
  have hb : baseN P layer tree % 2 ^ 64 = 0 := by unfold baseN; omega
  rw [u_lor, u_lor, lit_toNat _ (by omega), hB, ha, or_add hb (by omega)]
  exact or_add' (n := 32) (by omega) hi

/-- The address word of the root: the height, then the base; the index is 0. -/
theorem adrTop {B : UInt256} {P : Bytes} {layer tree z c : ℕ} (hP : P.length = 20) (hl : layer < 2 ^ 8)
    (ht : tree < 2 ^ 64) (hB : B.toNat = baseN P layer tree) (hc : c = z * 2 ^ 32) (hz : z < 2 ^ 8) :
    wb32 (UInt256.lor (UInt256.ofNat c) B) (P.drop 10 ++ adrs layer tree TREE 0 z 0) := by
  subst hc
  refine baseN_wb32 hP hl ht (by omega) (by norm_num) ?_
  have hb : baseN P layer tree % 2 ^ 64 = 0 := by unfold baseN; omega
  rw [u_lor, lit_toNat _ (by omega), hB, or_add' hb (by omega), Nat.add_zero]

/-- The base word of the trees of layers 0 and 1, from the word with the layer and the tree. -/
theorem base01 {pb ts : UInt256} {P : Bytes} {layer tree : ℕ} (hpb : PBase pb P) (hl : layer < 2 ^ 8)
    (ht : tree < 2 ^ 64) (hts : ts.toNat = layer * 2 ^ 248 + tree * 2 ^ 184) :
    (UInt256.lor pb (UInt256.shiftRight (UInt256.lor (UInt256.shiftLeft (UInt256.ofNat 1) (UInt256.ofNat 177)) ts)
      (UInt256.ofNat 80))).toNat = baseN P layer tree := by
  have e1 : (UInt256.shiftLeft (UInt256.ofNat 1) (UInt256.ofNat 177)).toNat = 2 ^ 177 := by decide +kernel
  have e2 : 2 ^ 177 ||| (layer * 2 ^ 248 + tree * 2 ^ 184) = layer * 2 ^ 248 + tree * 2 ^ 184 + 2 ^ 177 :=
    or_add' (n := 184) (by omega) (by norm_num)
  rw [u_lor, sr _ _ (by norm_num), u_lor, e1, hts, e2, pbase_toNat hpb, or_add (n := 176) (by omega) (by omega)]
  unfold baseN; omega

/-- The address word of the one-time signature, at the top of its word. -/
theorem adrWots {w : UInt256} {layer tree ty leaf : ℕ} (hl : layer < 2 ^ 8) (ht : tree < 2 ^ 64) (hty : ty < 2 ^ 8)
    (hlf : leaf < 2 ^ 32)
    (hw : w.toNat = layer * 2 ^ 248 + tree * 2 ^ 184 + ty * 2 ^ 176 + leaf * 2 ^ 144) :
    wb32 w (adrs layer tree ty leaf ++ List.replicate 10 0) := by
  refine wb32_of_toNat (by simp [adrs_length]) ?_
  have h0 : Spec.toNat (List.replicate 10 (0 : UInt8)) = 0 := by decide
  have := adrs_toNat [] layer tree ty leaf 0 0 hl ht hty hlf (by norm_num) (by norm_num)
  rw [List.nil_append] at this
  rw [toNat_app, h0, List.length_replicate, this, hw]
  simp [Spec.toNat]; ring

/-! ### One level of a path -/

/-- The state between two levels: the node of level `z` in `v`, `P` at 0 and `Q` at 128. -/
structure Inv (P Q : Bytes) (layer tree idx : ℕ) (pk auth : Bytes) (z : ℕ) (v : UInt256) (m : ByteArray) : Prop where
  hv : wrep v (pval P layer tree idx pk auth z)
  h0 : memHas m 0 P
  h128 : memHas m 128 Q

set_option maxHeartbeats 1000000 in
/-- The level from a state with only the first 10 bytes of `P` at 0. -/
theorem level {P Q auth pk : Bytes} {layer tree idx L : ℕ} {cd m : ByteArray} {p0 z : ℕ} {v s w q : UInt256}
    (hP : P.length = 20) (hal : auth.length = 20 * L) (hauth : memHas cd p0 auth) (hsz : p0 + 20 * L ≤ cd.size)
    (hL : L ≤ 20) (hidx : idx < 2 ^ 32) (hz : z < L)
    (hv : wrep v (pval P layer tree idx pk auth z)) (h0 : memHas m 0 (P.take 10)) (h128 : memHas m 128 Q)
    (hs : s = if idx / 2 ^ z % 2 = 0 then UInt256.ofNat 42 else UInt256.ofNat 62) (hq : q.toNat = p0 + 20 * z)
    (hw : wb32 w (P.drop 10 ++ adrs layer tree TREE 0 (z + 1) (idx / 2 ^ (z + 1)))) :
    let M := w.toByteArray.write 0 (cd.write q.toNat (v.toByteArray.write 0 m s.toNat 32)
      (UInt256.sub (UInt256.ofNat 104) s).toNat (UInt256.ofNat 20).toNat) (UInt256.ofNat 10).toNat 32
    Inv P Q layer tree idx pk auth (z + 1) (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 82) M) M := by
  intro M
  have hxn : (UInt256.ofNat idx).toNat = idx := lit_toNat idx (by omega)
  have hS : memHas cd q.toNat ((auth.drop (20 * z)).take 20) := by
    rw [hq]; exact memHas_take (memHas_drop hauth _ (by omega)) 20
  have hSl : ((auth.drop (20 * z)).take 20).length = 20 := by simp [hal]; omega
  have hM : M = w.toByteArray.write 0 (cput z (UInt256.ofNat idx) q cd m v) (UInt256.ofNat 10).toNat 32 := by
    unfold cput; rw [fpos_eq z (by omega), hxn, ← hs]
  obtain ⟨hH, -, hf⟩ := clevel_mem (x0 := UInt256.ofNat idx) z (by omega) hP h0 hv hS hSl (by omega) hw
  rw [← hM] at hH hf
  rw [hxn] at hH
  have hil : (if idx / 2 ^ z % 2 = 0 then pval P layer tree idx pk auth z ++ (auth.drop (20 * z)).take 20
      else (auth.drop (20 * z)).take 20 ++ pval P layer tree idx pk auth z).length = 40 := by
    have := wrep_len hv
    split <;> simp only [List.length_append, this, hSl]
  have hk := kec_wrep (a := ⟨0⟩) (n := UInt256.ofNat 82) hH (by
    rw [List.length_append, hil, List.length_append, hP, adrs_length]; rfl)
  refine ⟨?_, ?_, memHas_congr (fun i hi _ => hf i (by omega)) h128⟩
  · rw [pval]
    simp only [Pure.treeNodeP, Pure.thP, show Spec.N = 20 from rfl]
    exact hk
  · rw [List.append_assoc] at hH
    exact (memHas_append.mp hH).1

/-! ### Setup of WOTS+C -/

/-- What memory and the digest word are at a call of the routine, for the message `Mb` of the layer
and the first 4 bytes `ctr` of its signature. -/
structure AtWots (m : ByteArray) (K : UInt256) (P Mb ctr : Bytes) (layer tree leaf : ℕ) : Prop where
  hK : K.toNat = wnum P layer tree leaf Mb ctr
  h0 : memHas m 0 (P ++ adrs layer tree CHAIN leaf)
  h128 : memHas m 128 (P ++ adrs layer tree WOTS_PK leaf)

set_option maxHeartbeats 1000000 in
/-- The encoding hash of a layer and the two addresses: the state at the call. -/
theorem enc_sem {P Mb ctr : Bytes} {layer tree leaf : ℕ} {cd m : ByteArray} {v we wk wc q : UInt256}
    (hP : P.length = 20) (hv : wrep v Mb) (h0 : memHas m 0 P) (h128 : memHas m 128 P)
    (hcl : ctr.length = 4) (hctr : memHas cd q.toNat ctr)
    (hwe : wb32 we (adrs layer tree ENCODING leaf ++ List.replicate 10 0))
    (hwk : wb32 wk (adrs layer tree WOTS_PK leaf ++ List.replicate 10 0))
    (hwc : wb32 wc (adrs layer tree CHAIN leaf ++ List.replicate 10 0)) :
    let M1 := (uInt256OfByteArray (cd.readBytes q.toNat 32)).toByteArray.write 0
      (v.toByteArray.write 0 (we.toByteArray.write 0 m (UInt256.ofNat 20).toNat 32) (UInt256.ofNat 42).toNat 32)
      (UInt256.ofNat 62).toNat 32
    AtWots (wc.toByteArray.write 0 (wk.toByteArray.write 0 M1 (UInt256.ofNat 148).toNat 32) (UInt256.ofNat 20).toNat 32)
      (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 66) M1) P Mb ctr layer tree leaf := by
  intro M1
  have e20 : (UInt256.ofNat 20).toNat = 20 := rfl
  have e42 : (UInt256.ofNat 42).toNat = 42 := rfl
  have e62 : (UInt256.ofNat 62).toNat = 62 := rfl
  have e148 : (UInt256.ofNat 148).toNat = 148 := rfl
  have hMl := wrep_len hv
  have ha : ∀ (w : UInt256) (ty : ℕ) (mm : ByteArray) (d : ℕ), wb32 w (adrs layer tree ty leaf ++ List.replicate 10 0) →
      memHas (w.toByteArray.write 0 mm d 32) d (adrs layer tree ty leaf) := fun w ty mm d h => by
    have := memHas_take (memHas_wb32 h mm d) 22
    rwa [List.take_append_of_le_length (by rw [adrs_length]), List.take_of_length_le (by rw [adrs_length])] at this
  have hH : memHas M1 0 (P ++ adrs layer tree ENCODING leaf ++ Mb ++ ctr) := by
    rw [memHas_append, memHas_append, memHas_append]
    simp only [M1, e20, e42, e62, List.length_append, hP, adrs_length, hMl]
    refine ⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩
    · exact memHas_wword_frame (memHas_wword_frame (memHas_wword_frame h0 _ _ (by omega)) _ _ (by omega)) _ _ (by omega)
    · exact memHas_wword_frame (memHas_wword_frame (ha we _ _ 20 hwe) _ _ (by rw [adrs_length]; omega)) _ _
        (by rw [adrs_length]; omega)
    · exact memHas_wword_frame (memHas_wword hv _ _) _ _ (by omega)
    · intro i hi
      rw [mb_wword, ite_eq_left (by omega), show 0 + (20 + 22 + 20) + i - 62 = i by omega, wbyte_calldataload _ _ _ (by omega),
        UInt8.ofNat_toNat]
      exact hctr i hi
  refine ⟨?_, ?_, ?_⟩
  · exact kec_toNat (a := ⟨0⟩) (n := UInt256.ofNat 66) hH (by simp [hP, adrs_length, hMl, hcl]; rfl)
  · rw [memHas_append, e20, e148, hP]
    refine ⟨memHas_wword_frame (memHas_wword_frame ?_ _ _ (by omega)) _ _ (by omega), ha wc _ _ 20 hwc⟩
    rw [List.append_assoc, List.append_assoc] at hH
    exact (memHas_append.mp hH).1
  · rw [memHas_append, e20, e148, hP]
    refine ⟨memHas_wword_frame (memHas_wword_frame ?_ _ _ (by omega)) _ _ (by omega),
      memHas_wword_frame (ha wk _ _ 148 hwk) _ _ (by omega)⟩
    simp only [M1, e20, e42, e62]
    exact memHas_wword_frame (memHas_wword_frame (memHas_wword_frame h128 _ _ (by omega)) _ _ (by omega)) _ _ (by omega)

def treeWord (l t : UInt256) : UInt256 :=
  UInt256.lor (UInt256.shiftLeft t (UInt256.ofNat 184)) (UInt256.shiftLeft l (UInt256.ofNat 248))

def leafWord (f : UInt256) : UInt256 := UInt256.shiftLeft f (UInt256.ofNat 144)

def encodeMem (m cd : ByteArray) (l t f v q : UInt256) : ByteArray :=
  let a := UInt256.lor (UInt256.lor (treeWord l t) (UInt256.shiftLeft (UInt256.ofNat 7) (UInt256.ofNat 176))) (leafWord f)
  (uInt256OfByteArray (cd.readBytes q.toNat 32)).toByteArray.write 0
    (v.toByteArray.write 0 (a.toByteArray.write 0 m (UInt256.ofNat 20).toNat 32) (UInt256.ofNat 42).toNat 32)
    (UInt256.ofNat 62).toNat 32

def chainMem (m : ByteArray) (ts lf : UInt256) : ByteArray :=
  let pk := UInt256.lor lf (UInt256.lor ts (UInt256.shiftLeft (UInt256.ofNat 1) (UInt256.ofNat 176)))
  (UInt256.lor ts lf).toByteArray.write 0 (pk.toByteArray.write 0 m (UInt256.ofNat 148).toNat 32) (UInt256.ofNat 20).toNat 32

theorem treeWord_nat {l t : UInt256} {layer tree : ℕ} (hl : l.toNat = layer) (hl' : layer < 2 ^ 8)
    (ht : t.toNat = tree) (ht' : tree < 2 ^ 64) :
    (treeWord l t).toNat = layer * 2 ^ 248 + tree * 2 ^ 184 := by
  unfold treeWord
  rw [u_lor, sl _ _ (by norm_num) (by omega), sl _ _ (by norm_num) (by omega), ht, hl,
    or_add' (n := 248) (by omega) (by omega)]

/-- The first three address types in the WOTS routine use the same position. -/
theorem encoding {P Mb ctr : Bytes} {layer tree leaf : ℕ} {cd m : ByteArray} {l t f v q : UInt256}
    (hl : l.toNat = layer) (hl' : layer < 2 ^ 8) (ht : t.toNat = tree) (ht' : tree < 2 ^ 64)
    (hf : f.toNat = leaf) (hf' : leaf < 2 ^ 32)
    (hP : P.length = 20) (hv : wrep v Mb) (h0 : memHas m 0 P) (h128 : memHas m 128 P)
    (hcl : ctr.length = 4) (hctr : memHas cd q.toNat ctr) :
    AtWots (chainMem (encodeMem m cd l t f v q) (treeWord l t) (leafWord f))
      (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 66) (encodeMem m cd l t f v q)) P Mb ctr layer tree leaf := by
  have hts := treeWord_nat hl hl' ht ht'
  have hlf : (leafWord f).toNat = leaf * 2 ^ 144 := by
    rw [leafWord, sl _ _ (by norm_num) (by omega), hf]
  unfold chainMem encodeMem
  dsimp only
  refine enc_sem hP hv h0 h128 hcl hctr ?_ ?_ ?_
  · refine adrWots hl' ht' (by decide) hf' ?_
    rw [u_lor, u_lor, hts, hlf,
      show (UInt256.shiftLeft (UInt256.ofNat 7) (UInt256.ofNat 176)).toNat = 7 * 2 ^ 176 by decide +kernel,
      or_add (n := 184) (b := 7 * 2 ^ 176) (by omega) (by norm_num), or_add (n := 176) (by omega) (by omega)]; rfl
  · refine adrWots hl' ht' (by decide) hf' ?_
    rw [u_lor, u_lor, hts, hlf,
      show (UInt256.shiftLeft (UInt256.ofNat 1) (UInt256.ofNat 176)).toNat = 1 * 2 ^ 176 by decide +kernel,
      or_add (n := 184) (b := 1 * 2 ^ 176) (by omega) (by norm_num), or_add' (n := 176) (by omega) (by omega)]; rfl
  · refine adrWots hl' ht' (by decide) hf' ?_
    rw [u_lor, hts, hlf, or_add (n := 176) (by omega) (by omega)]
    simp [CHAIN]

/-! ### The comparison with the root -/

theorem xor_toNat (a b : UInt256) : (UInt256.xor a b).toNat = a.toNat ^^^ b.toNat := by
  have h : a.toNat ^^^ b.toNat < 2 ^ 256 := Nat.xor_lt_two_pow a.val.isLt b.val.isLt
  exact Nat.mod_eq_of_lt h

theorem cmp_root {v Rw : UInt256} {M Rb : Bytes} (hv : wrep v M) (hR : wb32 Rw Rb) :
    UInt256.isZero (UInt256.shiftRight (UInt256.xor v Rw) (UInt256.ofNat 96)) = bw (M == Rb.take 20) := by
  have l2 := hR.1; have l4 := wrep_len hv
  have hv20 : v.toNat / 2 ^ 96 = Spec.toNat M := by
    have := toNat_div_eq v M 20 (by norm_num) (by omega) (fun j hj => by
      have e := hv.2 j hj; rw [← e, UInt8.toNat_ofNat', Nat.mod_eq_of_lt (wbyte_lt v j)])
    rwa [List.take_of_length_le (by omega), show 256 ^ (32 - 20) = 2 ^ 96 by norm_num] at this
  have hr := toNat_split Rb 20 (by omega)
  rw [l2, ← toNat_of_wb32 hR] at hr
  have hRd : Spec.toNat (Rb.drop 20) < 2 ^ 96 := by
    have := toNat_lt (Rb.drop 20); simp [l2] at this; norm_num at this ⊢; omega
  have hr20 : Rw.toNat / 2 ^ 96 = Spec.toNat (Rb.take 20) := by rw [hr]; norm_num at hRd ⊢; omega
  have hx : (UInt256.shiftRight (UInt256.xor v Rw) (UInt256.ofNat 96)).toNat = Spec.toNat M ^^^ Spec.toNat (Rb.take 20) := by
    rw [sr _ _ (by norm_num), xor_toNat, ← hv20, ← hr20, ← Nat.shiftRight_eq_div_pow, ← Nat.shiftRight_eq_div_pow,
      ← Nat.shiftRight_eq_div_pow, Nat.shiftRight_xor_distrib]
  by_cases h : M = Rb.take 20
  · have h0 : UInt256.shiftRight (UInt256.xor v Rw) (UInt256.ofNat 96) = UInt256.ofNat 0 :=
      u256_ext (by rw [hx, h, Nat.xor_self]; rfl)
    rw [h0, h, beq_self_eq_true]; rfl
  · have h1 : UInt256.shiftRight (UInt256.xor v Rw) (UInt256.ofNat 96) ≠ ⟨0⟩ := fun h0 => by
      rw [h0] at hx
      exact h (toNat_inj (by simp; omega) (Nat.xor_eq_zero_iff.mp hx.symm))
    rw [isZero_eq_zero_of_ne h1, beq_eq_false_iff_ne.mpr h]; rfl

end FeSphincs.Lay
