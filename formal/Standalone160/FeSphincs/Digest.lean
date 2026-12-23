import FeSphincs.CanonForsBase
import FeSphincs.LayersSem

/-! # Input slices, message digest and initial FORS addresses

The unaligned key loads may include bytes past a 20-byte component.
A consumer that needs the prefix uses only the first 20 bytes.
The H_msg buffer lives at 0x400, above both scratch buffers.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs
open LeanSphincs leanSphincs leanSphincs.Spec

set_option maxRecDepth 100000

def readW (cd : ByteArray) (p : ℕ) : UInt256 := uInt256OfByteArray (cd.readBytes p 32)

structure Inputs (cd : ByteArray) (Pb Rb msg sig : Bytes) : Prop where
  hP : wb32 (readW cd 132) Pb
  hR : wb32 (readW cd 152) Rb
  hmsg : memHas cd 228 msg
  hml : msg.length = 40
  hsig : memHas cd 324 sig
  hsl : sig.length = 6772
  size : cd.size = 7108

def firstMem (cd m : ByteArray) : ByteArray :=
  let frame := UInt256.shiftLeft (UInt256.ofNat 410856038481198384167604929972518803395671601) (UInt256.ofNat 96)
  let m0 := (readW cd 324).toByteArray.write 0 m 1024 32
  let m1 := (readW cd 132).toByteArray.write 0 m0 1044 32
  let m2 := (readW cd 152).toByteArray.write 0 m1 1064 32
  let m3 := frame.toByteArray.write 0 m2 1084 32
  cd.write 228 m3 1104 40

def firstHash (cd m : ByteArray) : UInt256 :=
  keccakWord (UInt256.ofNat 1024) (UInt256.ofNat 120) (firstMem cd m)

theorem copy_after {cd m : ByteArray} {a d s n : ℕ} {B : Bytes} (hb : s + n ≤ cd.size)
    (h : memHas m a B) (hle : a + B.length ≤ d) : memHas (cd.write s m d n) a B :=
  memHas_congr (fun i _ hi => (mb_write _ _ _ _ _ _ hb).trans (ite_eq_right (by omega))) h

/-- The bytes covered by the 120-byte H_msg hash. -/
theorem firstMem_has {cd m : ByteArray} {Pb Rb msg sig : Bytes} (h : Inputs cd Pb Rb msg sig) :
    memHas (firstMem cd m) 1024 (sig.take 20 ++ Pb.take 20 ++ Rb.take 20 ++ FRAME ++ msg) := by
  have l1 := h.hP.1
  have l2 := h.hR.1
  have hsl := h.hsl
  have hml := h.hml
  have hs : wrep (readW cd 324) (sig.take 20) :=
    wrep_cdl (by simp [hsl]) (memHas_take h.hsig 20)
  have hf : ∀ m' : ByteArray, memHas ((UInt256.shiftLeft (UInt256.ofNat 410856038481198384167604929972518803395671601)
      (UInt256.ofNat 96)).toByteArray.write 0 m' 1084 32) 1084 FRAME := fun m' => by
    have hh := memHas_take (memHas_wb32 frame_w m' 1084) 20
    rw [List.take_append_of_le_length (by simp [frame_len]), List.take_of_length_le (by simp [frame_len])] at hh
    exact hh
  have lj : (sig.take 20 ++ Pb.take 20 ++ Rb.take 20 ++ FRAME).length = 80 := by simp [l1, l2, hsl, frame_len]
  have bound : 228 + 40 ≤ cd.size := by rw [h.size]; decide
  unfold firstMem
  dsimp only
  rw [memHas_append, lj]
  constructor
  · refine copy_after bound ?_ (by omega)
    rw [memHas_append, memHas_append, memHas_append]
    simp only [List.length_append, List.length_take, l1, l2, hsl]
    refine ⟨⟨⟨?_, ?_⟩, ?_⟩, hf _⟩
    · refine memHas_wword_frame (memHas_wword_frame (memHas_wword_frame (memHas_wword hs _ _) _ _ ?_) _ _ ?_) _ _ ?_ <;> left <;> simp [hsl]
    · refine memHas_wword_frame (memHas_wword_frame (memHas_take (memHas_wb32 h.hP _ _) 20) _ _ ?_) _ _ ?_ <;> left <;> simp [l1]
    · exact memHas_wword_frame (memHas_take (memHas_wb32 h.hR _ _) 20) _ _ (by left; simp [l2])
  · change memHas _ 1104 msg
    intro i hi
    rw [mb_write _ _ _ _ _ _ bound, ite_eq_left (by omega), Nat.add_sub_cancel_left]
    exact h.hmsg i hi

def dg (Pb Rb msg sig : Bytes) : ℕ × List ℕ :=
  Pure.digestP (sig.take 20) (Pb.take 20) (Rb.take 20) msg

def idxOf (D : UInt256) : ℕ := (D.toNat / 2 ^ 48 % 2 ^ 25) * 32 + D.toNat / 2 ^ 40 % 32

theorem firstHash_spec {cd : ByteArray} (m : ByteArray) {Pb Rb msg sig : Bytes} (h : Inputs cd Pb Rb msg sig) :
    dg Pb Rb msg sig =
      (idxOf (firstHash cd m), (List.range 17).map fun c ↦ fs (firstHash cd m) c) := by
  have hd : (firstHash cd m).toNat = _ := kec_toNat (a := UInt256.ofNat 1024) (n := UInt256.ofNat 120)
    (firstMem_has (m := m) h) (by simp [h.hP.1, h.hR.1, frame_len, h.hsl, h.hml]; rfl)
  have hl : (Ethereum.KEC ⟨(sig.take 20 ++ Pb.take 20 ++ Rb.take 20 ++ FRAME ++ msg).toArray⟩).toList.length = 32 := by
    rw [EVM.byteArray_toList_eq_data, Array.length_toList, ByteArray.size_data, Reasoning.Theory.keccak_size]
  unfold dg Pure.digestP idxOf
  generalize (Ethereum.KEC ⟨(sig.take 20 ++ Pb.take 20 ++ Rb.take 20 ++ FRAME ++ msg).toArray⟩).toList = db at hl hd ⊢
  dsimp only
  rw [digest_bits db hl, digest_index db hl, ← hd]
  congr 1
  apply List.map_congr_left
  intro c hc
  rw [List.mem_range] at hc
  exact digest_idx _ c hc

variable {Pw : UInt256} {Pb : Bytes}

/-- `P[10:20]` as the code builds it. -/
def pbW (Pw : UInt256) : UInt256 :=
  UInt256.shiftLeft (UInt256.shiftRight Pw (UInt256.ofNat 96)) (UInt256.ofNat 176)

theorem pbW_toNat (hP : wb32 Pw Pb) : (pbW Pw).toNat = Spec.toNat ((Pb.take 20).drop 10) * 2 ^ 176 := by
  rw [← wP_toNat hP]
  unfold pbW wP
  rw [show (115792089237316195423570889227716603735216337268951367145133607836717993164800 : ℕ) = (2 ^ 80 - 1) * 2 ^ 176 by norm_num,
    f_shl Pw 80 80 176 (by norm_num) (by norm_num) (by norm_num), shiftLeft_toNat _ _ (by norm_num),
    shiftRight_toNat _ _ (by norm_num), show (2 : ℕ) ^ 256 = 2 ^ 80 * 2 ^ 176 by norm_num, Nat.mul_mod_mul_right]


/-- The 25-bit tree and 5-bit leaf fields of the message digest. -/
def bottomTree (D : UInt256) : UInt256 :=
  UInt256.shiftRight (UInt256.shiftLeft D (UInt256.ofNat 183)) (UInt256.ofNat 231)

def bottomLeaf (D : UInt256) : UInt256 :=
  UInt256.land (UInt256.ofNat 31) (UInt256.shiftRight D (UInt256.ofNat 40))

def bottomTS (D : UInt256) : UInt256 :=
  UInt256.shiftLeft (bottomTree D) (UInt256.ofNat 184)

def forsBase (Pw D : UInt256) : UInt256 :=
  UInt256.lor (pbW Pw) (UInt256.shiftRight
    (UInt256.lor (UInt256.lor (bottomTS D) (UInt256.shiftLeft (UInt256.ofNat 3) (UInt256.ofNat 176)))
      (Lay.leafWord (bottomLeaf D))) (UInt256.ofNat 80))

def rootsAddr (D : UInt256) : UInt256 :=
  UInt256.lor (Lay.leafWord (bottomLeaf D))
    (UInt256.lor (bottomTS D) (UInt256.shiftLeft (UInt256.ofNat 1) (UInt256.ofNat 178)))

def rootsMem (Pw D : UInt256) (m : ByteArray) : ByteArray :=
  (rootsAddr D).toByteArray.write 0 (Pw.toByteArray.write 0 (Pw.toByteArray.write 0 m 0 32) 128 32) 148 32

theorem bottomTree_nat (D : UInt256) : (bottomTree D).toNat = idxOf D / 32 := by
  rw [bottomTree, shiftRight_toNat _ _ (by decide), shiftLeft_toNat _ _ (by decide)]
  have h := shl_field D.toNat 183 231 25 (by omega) (by omega)
  have hlt : D.toNat * 2 ^ 183 % 2 ^ 256 / 2 ^ 231 < 2 ^ 25 := by
    rw [Nat.div_lt_iff_lt_mul (by positivity)]
    exact lt_of_lt_of_le (Nat.mod_lt _ (by positivity)) (by norm_num)
  rw [Nat.mod_eq_of_lt hlt] at h
  rw [h, show 231 - 183 = 48 by decide, idxOf]
  omega

theorem bottomLeaf_nat (D : UInt256) : (bottomLeaf D).toNat = idxOf D % 32 := by
  rw [bottomLeaf, uland_toNat, Nat.and_comm, shiftRight_toNat _ _ (by norm_num),
    show (UInt256.ofNat 31).toNat = 2 ^ 5 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod, idxOf]
  omega

theorem idxOf_lt (D : UInt256) : idxOf D < 2 ^ 30 := by unfold idxOf; omega

theorem bottomTS_nat (D : UInt256) : (bottomTS D).toNat = idxOf D / 32 * 2 ^ 184 := by
  have := idxOf_lt D
  rw [bottomTS, Lay.sl _ _ (by norm_num) (by have := bottomTree_nat D; omega), bottomTree_nat]

theorem leafWord_nat (D : UInt256) : (Lay.leafWord (bottomLeaf D)).toNat = idxOf D % 32 * 2 ^ 144 := by
  rw [Lay.leafWord, Lay.sl _ _ (by norm_num) (by have := bottomLeaf_nat D; omega), bottomLeaf_nat]

theorem pbW_ok (hP : wb32 Pw Pb) : PBase (pbW Pw) (Pb.take 20) := by
  have l := hP.1
  refine wb32_of_toNat (by simp [l]) ?_
  rw [show List.replicate 22 (0 : UInt8) = be 22 0 by simp [be], toNat_app, toNat_be, be_length, pbW_toNat hP]
  norm_num

theorem forsBase_ok (hP : wb32 Pw Pb) (D : UInt256) :
    wb32 (forsBase Pw D) ((Pb.take 20).drop 10 ++ adrs 0 (idxOf D / 32) FORS_TREE (idxOf D % 32)) := by
  have l := hP.1
  have := idxOf_lt D
  refine wb32_of_toNat (by simp [l, adrs_length]) ?_
  rw [forsBase, adrs_toNat _ _ _ _ _ _ _ (by norm_num) (by omega) (by norm_num [FORS_TREE])
    (by omega) (by norm_num) (by norm_num), u_lor, shiftRight_toNat _ _ (by norm_num), u_lor, u_lor,
    leafWord_nat, bottomTS_nat, pbW_toNat hP,
    show (UInt256.shiftLeft (UInt256.ofNat 3) (UInt256.ofNat 176)).toNat = 3 * 2 ^ 176 by decide +kernel,
    or_add (b := 3 * 2 ^ 176) (n := 184) (by omega) (by norm_num),
    or_add (b := idxOf D % 32 * 2 ^ 144) (n := 176) (by omega) (by omega), or_add (n := 176) (by omega) (by omega)]
  simp only [FORS_TREE]
  omega

theorem rootsAddr_ok (D : UInt256) :
    wb32 (rootsAddr D) (adrs 0 (idxOf D / 32) FORS_ROOTS (idxOf D % 32) ++ List.replicate 10 0) := by
  have := idxOf_lt D
  refine Lay.adrWots (by norm_num) (by omega) (by norm_num [FORS_ROOTS]) (by omega) ?_
  rw [rootsAddr, u_lor, u_lor, leafWord_nat, bottomTS_nat,
    show (UInt256.shiftLeft (UInt256.ofNat 1) (UInt256.ofNat 178)).toNat = 4 * 2 ^ 176 by decide +kernel,
    or_add (b := 4 * 2 ^ 176) (n := 184) (by omega) (by norm_num),
    or_add' (b := idxOf D % 32 * 2 ^ 144) (n := 176) (by omega) (by omega)]
  simp only [FORS_ROOTS]
  omega

theorem rootsMem_ok (hP : wb32 Pw Pb) (D : UInt256) (m : ByteArray) (sigF : Bytes) :
    memHas (rootsMem Pw D m) 0 (Pb.take 20) ∧
    memHas (rootsMem Pw D m) 128 (fbuf (Pb.take 20) (adrs 0 (idxOf D / 32) FORS_ROOTS (idxOf D % 32))
      sigF (idxOf D / 32) (idxOf D % 32) D 0) := by
  have hP20 : ∀ (m : ByteArray) (a : ℕ), memHas (Pw.toByteArray.write 0 m a 32) a (Pb.take 20) :=
    fun m a => memHas_take (memHas_wb32 hP m a) 20
  have hPm : (Pb.take 20).length = 20 := by simp [hP.1]
  unfold rootsMem
  refine ⟨memHas_wword_frame (memHas_wword_frame (hP20 _ _) _ _ (by left; omega)) _ _ (by left; omega), ?_⟩
  unfold fbuf
  rw [List.range_zero, List.flatMap_nil, List.append_nil, memHas_append, hPm]
  refine ⟨memHas_wword_frame (hP20 _ _) _ _ (by left; omega), ?_⟩
  have hh := memHas_take (memHas_wb32 (rootsAddr_ok D) (Pw.toByteArray.write 0 (Pw.toByteArray.write 0 m 0 32) 128 32) 148) 22
  rwa [List.take_append_of_le_length (by rw [adrs_length]), List.take_of_length_le (by rw [adrs_length])] at hh

end FeSphincs
