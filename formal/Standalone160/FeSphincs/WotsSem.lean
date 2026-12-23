import FeSphincs.Iface
import LeanSphincs.Swar

/-!
# The one-time signature routine: what its memory and words mean

The facts shared by all three builds cover a chain step as a function
of memory and value (`smem`, `sval`), the digits in the two nibble words (`oW`, `eW`), and the digit sum.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs

open LeanSphincs leanSphincs leanSphincs.Spec


theorem mb_byte (x : UInt8) (m : ByteArray) (d i : ℕ) :
    mb ((⟨#[x]⟩ : ByteArray).write 0 m d 1) i = if i = d then x else mb m i := by
  rw [mb_write _ _ _ _ _ _ (by show 0 + 1 ≤ 1; omega)]
  by_cases h : i = d
  · subst h; rw [ite_eq_left (by omega), ite_eq_left rfl, Nat.sub_self]; rfl
  · rw [ite_eq_right (by omega), ite_eq_right h]

/-- The memory after one chain step at position `j`. -/
def smem (j : ℕ) (m : ByteArray) (v : UInt256) : ByteArray :=
  v.toByteArray.write 0 ((⟨#[UInt8.ofNat (UInt256.ofNat j).toNat]⟩ : ByteArray).write 0 m (UInt256.ofNat 41).toNat 1)
    (UInt256.ofNat 42).toNat 32

/-- The value after one chain step. -/
def sval (j : ℕ) (m : ByteArray) (v : UInt256) : UInt256 :=
  keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 62) (smem j m v)

/-- Chain steps at the positions `js`. -/
def srun : List ℕ → ByteArray → UInt256 → ByteArray × UInt256
  | [], m, v => (m, v)
  | j :: js, m, v => srun js (smem j m v) (sval j m v)

theorem smem_out (j : ℕ) (m : ByteArray) (v : UInt256) (i : ℕ) (hi : i < 41 ∨ 74 ≤ i) :
    mb (smem j m v) i = mb m i := by
  unfold smem
  rw [show (UInt256.ofNat 41).toNat = 41 from rfl, show (UInt256.ofNat 42).toNat = 42 from rfl,
    mb_wword_out _ _ _ _ (by omega), mb_byte, ite_eq_right (by omega)]

theorem smem_has {m : ByteArray} {v : UInt256} {Q D : List UInt8} {j : ℕ}
    (hQ : memHas m 0 Q) (hQl : Q.length = 41) (hv : wrep v D) (hj : j < 256) :
    memHas (smem j m v) 0 (Q ++ [UInt8.ofNat j] ++ D) := by
  refine memHas_append.mpr ⟨memHas_append.mpr ⟨?_, ?_⟩, ?_⟩
  · exact memHas_congr (fun i _ hi => smem_out j m v i (by omega)) hQ
  · rw [memHas_singleton, hQl]
    unfold smem
    rw [show (UInt256.ofNat 41).toNat = 41 from rfl, show (UInt256.ofNat 42).toNat = 42 from rfl,
      mb_wword_out _ _ _ _ (by omega), mb_byte, ite_eq_left (by omega), lit_toNat j (by omega)]
  · unfold smem
    simp only [List.length_append, hQl, List.length_singleton, lit_toNat 42 (by norm_num)]
    exact memHas_wword hv _ 42

theorem srun_spec (Q : List UInt8) (hQl : Q.length = 41) :
    ∀ (js : List ℕ) (m : ByteArray) (v : UInt256) (D : List UInt8), memHas m 0 Q → wrep v D →
      (∀ j ∈ js, j < 256) →
      wrep (srun js m v).2 (js.foldl (cstep Q) D) ∧ memHas (srun js m v).1 0 Q ∧
        ∀ i, 74 ≤ i → mb (srun js m v).1 i = mb m i
  | [], m, v, D, hQ, hv, _ => ⟨hv, hQ, fun _ _ => rfl⟩
  | j :: js, m, v, D, hQ, hv, hjs => by
    have hj := hjs j (by simp)
    have h1 := smem_has hQ hQl hv hj
    have hv1 : wrep (sval j m v) (cstep Q D j) :=
      kec_wrep (a := ⟨0⟩) h1 (by simp [hQl, (wrep_len hv)]; rfl)
    obtain ⟨a, b, c⟩ := srun_spec Q hQl js (smem j m v) (sval j m v) (cstep Q D j)
      (memHas_congr (fun i _ hi => smem_out j m v i (by omega)) hQ) hv1 (fun j h => hjs j (by simp [h]))
    exact ⟨a, b, fun i hi => (c i hi).trans (smem_out j m v i (by omega))⟩

/-- `MLOAD`: byte `j` of the word is memory byte `a + j`. -/
theorem wbyte_memLoad (a : UInt256) (m : ByteArray) (j : ℕ) (hj : j < 32) :
    wbyte (memLoad a m) j = (mb m (a.toNat + j)).toNat := by
  unfold memLoad
  split_ifs with h
  · rw [mb_of_size_le (by omega)]
    unfold wbyte
    rw [show (⟨0⟩ : UInt256).toNat = 0 from rfl, Nat.zero_div]; rfl
  · rw [wbyte_ofNat_fromBE _ (readWithPadding_size _ _ _) j hj, mb_readWithPadding, ite_eq_left hj]

theorem wrep_mload {a : UInt256} {m : ByteArray} {D : List UInt8} (hD : D.length = 20)
    (h : memHas m a.toNat D) : wrep (memLoad a m) D :=
  ⟨hD, fun j hj => by rw [wbyte_memLoad _ _ _ (by omega), UInt8.ofNat_toNat, h j (by omega)]⟩

/-! ### The digits -/

/-- The high nibbles of the digit bytes: the digits with even index. -/
def oW (K : UInt256) : UInt256 := UInt256.land (UInt256.ofNat 85970684548876642247275578395075471744466620175) (UInt256.shiftRight K (UInt256.ofNat 100))

/-- The low nibbles of the digit bytes: the digits with odd index. -/
def eW (K : UInt256) : UInt256 := UInt256.land (UInt256.ofNat 85970684548876642247275578395075471744466620175) (UInt256.shiftRight K (UInt256.ofNat 96))

theorem m1_byte (j : ℕ) (h1 : 12 ≤ j) (h2 : j < 32) : wbyte (UInt256.ofNat 85970684548876642247275578395075471744466620175) j = 15 := by
  unfold wbyte
  interval_cases j <;> decide +kernel

theorem nib_byte (K : UInt256) (s : ℕ) (hs : s < 256) (j : ℕ) (h1 : 12 ≤ j) (h2 : j < 32) :
    wbyte (UInt256.land (UInt256.ofNat 85970684548876642247275578395075471744466620175) (UInt256.shiftRight K (UInt256.ofNat s))) j =
      K.toNat / 2 ^ (s + 8 * (31 - j)) % 16 := by
  rw [wbyte_land, m1_byte j h1 h2, Nat.land_comm, show (15 : ℕ) = 2 ^ 4 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  unfold wbyte
  rw [shiftRight_toNat _ s hs, Nat.div_div_eq_div_mul, show (256 : ℕ) = 2 ^ 8 from rfl, ← pow_mul, ← pow_add]
  rw [Nat.mod_mod_of_dvd _ (by norm_num)]

theorem nib_lt (K : UInt256) (s : ℕ) :
    (UInt256.land (UInt256.ofNat 85970684548876642247275578395075471744466620175) (UInt256.shiftRight K (UInt256.ofNat s))).toNat < 256 ^ 20 := by
  rw [uland_toNat, lit_toNat 85970684548876642247275578395075471744466620175 (by norm_num)]
  exact lt_of_le_of_lt Nat.and_le_left (by norm_num)

/-- Digit `2q` is byte `12 + q` of `oW`. -/
theorem oW_dig (K : UInt256) (n q : ℕ) (hn : n = 2 * q) (hq : q < 20) : wbyte (oW K) (12 + q) = wdig K.toNat n := by
  subst hn
  unfold oW wdig
  rw [nib_byte K 100 (by norm_num) _ (by omega) (by omega)]
  congr 3; omega

theorem eW_dig (K : UInt256) (n q : ℕ) (hn : n = 2 * q + 1) (hq : q < 20) : wbyte (eW K) (12 + q) = wdig K.toNat n := by
  subst hn
  unfold eW wdig
  rw [nib_byte K 96 (by norm_num) _ (by omega) (by omega)]
  congr 3; omega

/-- The three ways the code reads a digit. -/
theorem rd_top (w : UInt256) (hw : w.toNat < 256 ^ 20) :
    (UInt256.shiftRight w (UInt256.ofNat 152)).toNat = wbyte w (12 + 0) := by
  rw [shiftRight_toNat _ 152 (by norm_num)]
  unfold wbyte
  rw [show (256 : ℕ) ^ (31 - (12 + 0)) = 2 ^ 152 by norm_num, Nat.mod_eq_of_lt]
  rw [Nat.div_lt_iff_lt_mul (by positivity)]
  exact lt_of_lt_of_eq hw (by norm_num)

theorem rd_mid (w : UInt256) (b : ℕ) (hb : b < 32) : (UInt256.byteAt (UInt256.ofNat b) w).toNat = wbyte w b :=
  byteAt_toNat b w hb

theorem rd_low (w : UInt256) : (UInt256.land (UInt256.ofNat 255) w).toNat = wbyte w (12 + 19) := by
  rw [uland_toNat, show (UInt256.ofNat 255).toNat = 2 ^ 8 - 1 from rfl, Nat.land_comm, Nat.and_two_pow_sub_one_eq_mod]
  unfold wbyte
  norm_num

theorem wdig_lt (h n : ℕ) : wdig h n < 16 := Nat.mod_lt _ (by norm_num)

/-! ### The digit sum -/

/-- The digit sum the code computes. -/
def feSwar (K : UInt256) : UInt256 :=
  UInt256.mod
    (UInt256.land (UInt256.ofNat 5686776798952929642815894290724836652357714175)
      ((UInt256.shiftRight (oW K + eW K) (UInt256.ofNat 8)) + (oW K + eW K)))
    (UInt256.ofNat 65535)

theorem mod65535_toNat (a : UInt256) :
    (UInt256.mod a (UInt256.ofNat 65535)).toNat = a.toNat % 65535 := by
  rfl

open Swar in
/-- Reducing the packed lanes modulo 65535 adds them since 65536 ≡ 1.
The sum never reaches the modulus, even with the coarser bound of 62 per lane. -/
theorem lane_sum (c : ℕ → ℕ) (hc : ∀ k < 10, c k ≤ 62) :
    pl 16 10 c % 65535 =
      pl 16 10 c * 22301085486089920167905467806764065303363585 % 2 ^ 256 / 2 ^ 144 % 2 ^ 16 := by
  rw [swar_mul c hc]
  have h (x y : ℕ) : (x + 2 ^ 16 * y) % 65535 = (x + y % 65535) % 65535 := by
    rw [show (2 : ℕ) ^ 16 = 1 + 65535 by decide, add_mul, one_mul, ← add_assoc,
      Nat.add_mul_mod_self_left, Nat.add_mod_mod]
  have := hc 0 (by decide); have := hc 1 (by decide); have := hc 2 (by decide)
  have := hc 3 (by decide); have := hc 4 (by decide); have := hc 5 (by decide)
  have := hc 6 (by decide); have := hc 7 (by decide); have := hc 8 (by decide); have := hc 9 (by decide)
  simp only [pl, h, Nat.add_mod_mod, Nat.zero_mod, Nat.add_zero]
  norm_num
  rw [Nat.mod_eq_of_lt (by omega)]
  omega

open Swar in
theorem pl_snoc (s : ℕ) : ∀ (L : ℕ) (f : ℕ → ℕ), pl s (L + 1) f = pl s L f + 2 ^ (s * L) * f L
  | 0, f => by simp [pl]
  | L + 1, f => by
    rw [pl, pl_snoc s L, pl]
    rw [Nat.mul_succ, pow_add]; ring

open Swar in
theorem pl_fold' (L : ℕ) (a : ℕ → ℕ) (ha : a 0 < 2 ^ 8) :
    pl 8 (L + 1) a / 2 ^ 8 + pl 8 (L + 1) a = pl 8 (L + 1) (fun j ↦ (if j < L then a (j + 1) else 0) + a j) := by
  rw [← pl_add]
  congr 1
  rw [pl_snoc 8 L (fun j ↦ if j < L then a (j + 1) else 0)]
  simp only [lt_irrefl, ite_false, Nat.mul_zero, Nat.add_zero]
  rw [pl_congr 8 L (fun j ↦ if j < L then a (j + 1) else 0) (fun j ↦ a (j + 1)) (fun j hj ↦ ite_eq_left hj)]
  rw [pl, Nat.add_mul_div_left _ _ (by positivity), Nat.div_eq_of_lt ha, Nat.zero_add]

open Swar in
theorem pl_fold (a : ℕ → ℕ) (ha : ∀ j < 20, a j ≤ 30) :
    pl 8 20 a / 2 ^ 8 + pl 8 20 a = pl 8 20 (fun j ↦ (if j < 19 then a (j + 1) else 0) + a j) :=
  pl_fold' 19 a (by have := ha 0 (by omega); omega)

open Swar in
set_option maxHeartbeats 1000000 in
/-- **The digit sum** of the top 40 digits of `K`. -/
theorem feSwar_toNat (K : UInt256) :
    (feSwar K).toNat = ((List.range 40).map fun i ↦ K.toNat / 2 ^ (256 - 4 * (i + 1)) % 16).sum := by
  unfold feSwar oW eW
  have hK := toNat_lt_256pow K
  simp only [mod65535_toNat, land_toNat', add_toNat', shiftRight_toNat _ 96 (by norm_num),
    shiftRight_toNat _ 100 (by norm_num), shiftRight_toNat _ 8 (by norm_num),
    lit_toNat 85970684548876642247275578395075471744466620175 (by norm_num), lit_toNat 5686776798952929642815894290724836652357714175 (by norm_num), size_eq']
  rw [← m1_eq, ← m2_eq, show (100 : ℕ) = 96 + 4 by rfl, pow_add, ← Nat.div_div_eq_div_mul]
  generalize ht : K.toNat / 2 ^ 96 = t
  have h1 : ∀ x, laneMask 8 4 20 &&& x ≤ 85970684548876642247275578395075471744466620175 := fun x ↦ m1_eq ▸ Nat.and_le_left
  rw [Nat.mod_eq_of_lt (show (laneMask 8 4 20 &&& t / 2 ^ 4) + (laneMask 8 4 20 &&& t) < 2 ^ 256 by
    have := h1 (t / 2 ^ 4); have := h1 t; omega)]
  have hA : (laneMask 8 4 20 &&& t / 2 ^ 4) + (laneMask 8 4 20 &&& t) =
      pl 8 20 (fun j ↦ t / 2 ^ 4 / 2 ^ (8 * j) % 2 ^ 4 + t / 2 ^ (8 * j) % 2 ^ 4) := by
    rw [Nat.land_comm, Nat.land_comm _ t, and_laneMask 8 4 (by norm_num), and_laneMask 8 4 (by norm_num), pl_add]
  have hAlt : (laneMask 8 4 20 &&& t / 2 ^ 4) + (laneMask 8 4 20 &&& t) < 2 ^ 250 := by
    have := h1 (t / 2 ^ 4); have := h1 t; omega
  generalize hAg : (laneMask 8 4 20 &&& t / 2 ^ 4) + (laneMask 8 4 20 &&& t) = A at *
  rw [Nat.mod_eq_of_lt (show A / 2 ^ 8 + A < 2 ^ 256 by omega)]
  have hB : laneMask 16 8 10 &&& (A / 2 ^ 8 + A) =
      pl 16 10 (fun k ↦ (t / 2 ^ (8 * (2 * k)) % 2 ^ 4 + t / 2 ^ 4 / 2 ^ (8 * (2 * k)) % 2 ^ 4) +
        (t / 2 ^ (8 * (2 * k + 1)) % 2 ^ 4 + t / 2 ^ 4 / 2 ^ (8 * (2 * k + 1)) % 2 ^ 4)) := by
    rw [Nat.land_comm, and_laneMask 16 8 (by norm_num), hA, pl_fold _ (fun j _ ↦ by
      have := Nat.mod_lt (t / 2 ^ (8 * j)) (show 0 < 2 ^ 4 by norm_num)
      have := Nat.mod_lt (t / 2 ^ 4 / 2 ^ (8 * j)) (show 0 < 2 ^ 4 by norm_num); omega)]
    apply pl_congr
    intro k hk
    rw [show 16 * k = 8 * (2 * k) by ring, pl_digit 8 20 _ (fun j _ ↦ ?_) _ (by omega), ite_eq_left (by omega)]
    · ring
    · have := Nat.mod_lt (t / 2 ^ (8 * j)) (show 0 < 2 ^ 4 by norm_num)
      have := Nat.mod_lt (t / 2 ^ 4 / 2 ^ (8 * j)) (show 0 < 2 ^ 4 by norm_num)
      have := Nat.mod_lt (t / 2 ^ (8 * (j + 1))) (show 0 < 2 ^ 4 by norm_num)
      have := Nat.mod_lt (t / 2 ^ 4 / 2 ^ (8 * (j + 1))) (show 0 < 2 ^ 4 by norm_num)
      split_ifs <;> omega
  rw [hB, lane_sum _ (fun _ _ ↦ by omega), swar_sum, ← ht]
  congr 1
  apply List.map_congr_left
  intro i hi
  rw [List.mem_range] at hi
  rw [Nat.div_div_eq_div_mul, ← pow_add, show 96 + 4 * (39 - i) = 256 - 4 * (i + 1) by omega]

/-! ### The number of steps -/

/-- The steps of the chains before chain `n`. -/
def wsteps (h n : ℕ) : ℕ := ((List.range n).map fun i ↦ 15 - wdig h i).sum

theorem wsteps_succ (h n : ℕ) : wsteps h (n + 1) = wsteps h n + (15 - wdig h n) := by
  simp [wsteps, List.range_succ]

theorem wsteps_mono (h m n : ℕ) (hmn : m ≤ n) : wsteps h m ≤ wsteps h n := by
  induction n, hmn using Nat.le_induction with
  | base => exact le_rfl
  | succ n _ ih => rw [wsteps_succ]; omega

/-- The digits of a signature that is not refused leave 225 steps. -/
theorem wsteps_total (h n : ℕ) : wsteps h n + ((List.range n).map fun i ↦ wdig h i).sum = 15 * n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [wsteps_succ, List.range_succ, List.map_append, List.sum_append]
    have := wdig_lt h n
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
    omega

end FeSphincs
