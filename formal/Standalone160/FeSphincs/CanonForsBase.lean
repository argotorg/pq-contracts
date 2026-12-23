import FeSphincs.Iface

/-!
# The unrolled FORS trees: what one hash does

`Inv` is the state between two hashes of a FORS tree: `P` at 0, the node so far in the word on top
of the stack and the buffer of the roots at `0x80`. `leaf_step`, `lev_step` and `store_mem` say
what the leaf hash, a level hash and the store of a root do to it, for the memory terms of the
block summaries. The generated files `CanonForsT*.lean` chain them.
-/

open Ethereum Ethereum.EVM Reasoning.Theory Reasoning.Reach

namespace FeSphincs

open LeanSphincs leanSphincs leanSphincs.Spec

variable {fork : Ethereum.Fork}

/-- What is fixed through the 17 trees. -/
structure FCtx (cd : ByteArray) (P sigF : Bytes) (tree leaf : ℕ) (D B K : UInt256) (A : Bytes) : Prop where
  hP : P.length = 20
  hl : sigF.length = 3740
  hsig : memHas cd 344 sigF
  hsz : 344 + 3740 ≤ cd.size
  hcds : cd.size < 2 ^ 256
  hB : wb32 B (P.drop 10 ++ adrs 0 tree FORS_TREE leaf)
  hK : K = UInt256.ofNat fK
  hA : A.length = 22

/-- The FORS index of tree `c`. -/
def fs (D : UInt256) (c : ℕ) : ℕ := D.toNat / 2 ^ (246 - 10 * c) % 1024

/-- The opening of tree `c`. -/
def fop (sigF : Bytes) (c : ℕ) : Bytes := (sigF.drop (220 * c)).take 220

/-- The buffer with the first `c` roots. -/
def fbuf (P A sigF : Bytes) (tree leaf : ℕ) (D : UInt256) (c : ℕ) : Bytes :=
  P ++ A ++ (List.range c).flatMap (mroot P tree leaf D.toNat sigF)

/-- The state after the hash that gives level `z` of tree `c`. -/
structure Inv (P A sigF : Bytes) (tree leaf : ℕ) (D : UInt256) (c z : ℕ) (v : UInt256) (m : ByteArray) : Prop where
  h0 : memHas m 0 P
  hv : wrep v (fval P tree leaf c (fs D c) (fop sigF c) z)
  hb : memHas m 128 (fbuf P A sigF tree leaf D c)

section
variable {cd : ByteArray} {P sigF A : Bytes} {tree leaf : ℕ} {D B K : UInt256}

theorem fs_lt (D : UInt256) (c : ℕ) : fs D c < 1024 := Nat.mod_lt _ (by norm_num)

theorem fop_len (h : FCtx cd P sigF tree leaf D B K A) (c : ℕ) (hc : c < 17) : (fop sigF c).length = 220 := by
  simp [fop, h.hl]; omega

theorem fop_mem (h : FCtx cd P sigF tree leaf D B K A) (c : ℕ) (hc : c < 17) :
    memHas cd (344 + 220 * c) (fop sigF c) := by
  exact memHas_take (memHas_drop h.hsig _ (by have := h.hl; omega)) 220

theorem inv_root (h : FCtx cd P sigF tree leaf D B K A) {c : ℕ} (hc : c < 17) {v : UInt256} {m : ByteArray}
    (i : Inv P A sigF tree leaf D c 10 v m) : wrep v (mroot P tree leaf D.toNat sigF c) := by
  have := i.hv
  rw [← forsRoot_eq _ _ _ _ _ _ (fop_len h c hc)] at this
  exact this

/-! ### The words -/

/-- The slot of a node by its bit. -/
theorem slot_eq {t : UInt256} {b : ℕ} (ht : t.toNat = b % 2) (hK : K = UInt256.ofNat fK) :
    UInt256.byteAt t K = if b % 2 = 0 then UInt256.ofNat 42 else UInt256.ofNat 62 := by
  subst hK
  have : t = UInt256.ofNat (b % 2) := u256_ext (by rw [ht, lit_toNat _ (by omega)])
  rw [this]
  rcases Nat.mod_two_eq_zero_or_one b with h | h <;> rw [h]
  · decide +kernel
  · decide +kernel

theorem land1 (a : UInt256) : (UInt256.land (UInt256.ofNat 1) a).toNat = a.toNat % 2 := by
  rw [uland_toNat, show (UInt256.ofNat 1).toNat = 1 from rfl, Nat.and_comm, Nat.and_one_is_mod]

theorem land1' (a : UInt256) : (UInt256.land a (UInt256.ofNat 1)).toNat = a.toNat % 2 := by
  rw [uland_toNat, show (UInt256.ofNat 1).toNat = 1 from rfl, Nat.and_one_is_mod]

/-- The index of level `z` of tree `c`. -/
def ix (D : UInt256) (c z : ℕ) : ℕ := c * 2 ^ (10 - z) + fs D c / 2 ^ z

theorem ix_bit (D : UInt256) (c z : ℕ) (hz : z ≤ 9) : ix D c z % 2 = fs D c / 2 ^ z % 2 := by
  unfold ix
  rw [show 10 - z = (9 - z) + 1 by omega, pow_succ, ← Nat.mul_assoc, Nat.add_comm, Nat.add_mul_mod_self_right]

/-- The index word of tree `c`, as the code builds it. -/
theorem ixT (D : UInt256) (c sh k : ℕ) (hc1 : 1 ≤ c) (hc : c < 17) (hk : k = c * 1024) (hsh : sh = 10 * c) :
    (UInt256.lor (UInt256.ofNat k) (UInt256.shiftRight (UInt256.shiftLeft D (UInt256.ofNat sh)) (UInt256.ofNat 246))).toNat
      = ix D c 0 := by
  subst hk hsh
  rw [u_lor, lit_toNat _ (by omega), shiftRight_toNat _ _ (by norm_num), shiftLeft_toNat _ _ (by omega)]
  have hf := shl_field D.toNat (10 * c) 246 10 (by omega) (by norm_num)
  have hlt : D.toNat * 2 ^ (10 * c) % 2 ^ 256 / 2 ^ 246 < 1024 := by
    rw [Nat.div_lt_iff_lt_mul (by positivity)]
    exact lt_of_lt_of_le (Nat.mod_lt _ (by positivity)) (by norm_num)
  rw [Nat.mod_eq_of_lt (by omega)] at hf
  rw [hf, or_add (n := 10) (by omega) (by omega)]
  simp [ix, fs]

theorem ixT' (D : UInt256) (c sh k : ℕ) (hc1 : 1 ≤ c) (hc : c < 17) (hk : k = c * 1024) (hsh : sh = 10 * c) :
    (UInt256.lor (UInt256.shiftRight (UInt256.shiftLeft D (UInt256.ofNat sh)) (UInt256.ofNat 246)) (UInt256.ofNat k)).toNat
      = ix D c 0 := by
  rw [← ixT D c sh k hc1 hc hk hsh, u_lor, u_lor, Nat.lor_comm]

theorem ix_shr {a : UInt256} {c : ℕ} (ha : a.toNat = ix D c 0) (z : ℕ) (hz : z ≤ 10) :
    (UInt256.shiftRight a (UInt256.ofNat z)).toNat = ix D c z := by
  rw [shiftRight_toNat _ _ (by omega), ha]
  have := fdiv c (fs D c) z (fs_lt D c) hz
  simpa [ix] using this

/-- Tree 0 shifts the digest itself. -/
theorem ix0 (D : UInt256) (z n : ℕ) (hz : z ≤ 9) (hn : n = 246 + z) :
    (UInt256.shiftRight D (UInt256.ofNat n)).toNat = ix D 0 z := by
  subst hn
  rw [shiftRight_toNat _ _ (by omega)]
  have hD : D.toNat < 2 ^ 256 := toNat_lt_256pow D
  have : D.toNat / 2 ^ 246 < 1024 := by
    rw [Nat.div_lt_iff_lt_mul (by positivity)]; exact lt_of_lt_of_le hD (by norm_num)
  simp only [ix, fs, Nat.zero_mul, Nat.zero_add, Nat.mul_zero, Nat.sub_zero]
  rw [Nat.mod_eq_of_lt this, Nat.div_div_eq_div_mul, ← pow_add]

theorem byte0 (D : UInt256) : UInt256.byteAt (⟨0⟩ : UInt256) D = UInt256.shiftRight D (UInt256.ofNat 248) := by
  have hD : D.toNat < 2 ^ 256 := toNat_lt_256pow D
  have e : UInt256.byteAt (⟨0⟩ : UInt256) D = UInt256.land (UInt256.shiftRight D (UInt256.ofNat 248)) (UInt256.ofNat 255) := by
    unfold UInt256.byteAt
    rw [ite_eq_right (by decide)]; rfl
  rw [e]
  apply u256_ext
  rw [uland_toNat, shiftRight_toNat _ _ (by norm_num), show (UInt256.ofNat 255).toNat = 2 ^ 8 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt]
  rw [Nat.div_lt_iff_lt_mul (by positivity)]; exact lt_of_lt_of_le hD (by norm_num)

theorem ixb0 (D : UInt256) : (UInt256.byteAt (⟨0⟩ : UInt256) D).toNat = ix D 0 2 := by
  rw [byte0]; exact ix0 D 2 248 (by omega) (by norm_num)

theorem ix09 (D : UInt256) : ix D 0 9 = ix D 0 9 % 2 := by
  have := fs_lt D 0
  unfold ix; omega

theorem ix_last (D : UInt256) (c : ℕ) (hc : c < 17) :
    (UInt256.ofNat c).toNat = ix D c 10 := by
  have := fs_lt D c
  unfold ix
  rw [lit_toNat _ (by omega), Nat.div_eq_of_lt (by omega)]
  simp

theorem ix_lt (D : UInt256) (c z : ℕ) (hc : c < 17) (hz : z ≤ 10) : ix D c z < 2 ^ 32 := by
  have h := fdiv c (fs D c) z (fs_lt D c) hz
  have := fs_lt D c
  unfold ix; rw [← h]
  exact lt_of_le_of_lt (Nat.div_le_self _ _) (by omega)

/-- The address word of level `z` of tree `c`, in one order of its parts. -/
theorem adrw (h : FCtx cd P sigF tree leaf D B K A) (c z : ℕ) (hc : c < 17) (hz : z ≤ 10) {a : UInt256}
    (ha : a.toNat = ix D c z) :
    wb32 (UInt256.lor (UInt256.lor B a) (UInt256.ofNat (z * 2 ^ 32)))
      (P.drop 10 ++ adrs 0 tree FORS_TREE leaf z (ix D c z)) := by
  have hb := h.hB
  rw [adrs_low] at hb ⊢
  have := wb32_low (by simp [h.hP, be_length]) hb z (by omega) (a := a) (by rw [ha]; exact ix_lt D c z hc hz)
  rwa [ha] at this

/-- The address word of the leaf: no height. -/
theorem adrw0 (h : FCtx cd P sigF tree leaf D B K A) (c : ℕ) (hc : c < 17) {a w : UInt256}
    (ha : a.toNat = ix D c 0) (hw : w = UInt256.lor B a ∨ w = UInt256.lor a B) :
    wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf 0 (ix D c 0)) := by
  refine wb32_congr (fun j _ => ?_) (adrw h c 0 hc (by omega) ha)
  rw [wbyte_lor, wbyte_ofNat _ _ (by norm_num)]
  rcases hw with rfl | rfl
  · simp
  · simp [wbyte_lor, Nat.lor_comm]

/-- The address word of a level from the base with the height already in it. -/
theorem adrwL (h : FCtx cd P sigF tree leaf D B K A) (c z n : ℕ) (hn : n = z * 2 ^ 32) (hc : c < 17) (hz : z ≤ 10)
    {a L w : UInt256} (ha : a.toNat = ix D c z) (hL : L = UInt256.lor B (UInt256.ofNat n))
    (hw : w = UInt256.lor L a ∨ w = UInt256.lor a L) :
    wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf z (ix D c z)) := by
  subst hn hL
  refine wb32_congr (fun j _ => ?_) (adrw h c z hc hz ha)
  rcases hw with rfl | rfl <;> simp only [wbyte_lor] <;> ac_rfl

/-- The address word of a level, its three parts in any order. -/
theorem adrwG (h : FCtx cd P sigF tree leaf D B K A) (c z n : ℕ) (hn : n = z * 2 ^ 32) (hc : c < 17) (hz : z ≤ 10)
    {a w : UInt256} (ha : a.toNat = ix D c z)
    (hw : ∀ j, (wbyte B j ||| wbyte a j) ||| wbyte (UInt256.ofNat n) j = wbyte w j) :
    wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf z (ix D c z)) := by
  subst hn
  refine wb32_congr (fun j _ => ?_) (adrw h c z hc hz ha)
  rw [← hw j, wbyte_lor, wbyte_lor]

/-- The address word of the root of tree `c`: one constant. -/
theorem adrw10 (h : FCtx cd P sigF tree leaf D B K A) (c n : ℕ) (hn : n = 10 * 2 ^ 32 + c) (hc : c < 17)
    {w : UInt256} (hw : w = UInt256.lor B (UInt256.ofNat n) ∨ w = UInt256.lor (UInt256.ofNat n) B) :
    wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf 10 (ix D c 10)) := by
  subst hn
  have hi : ix D c 10 = c := by
    have := fs_lt D c
    unfold ix; rw [Nat.div_eq_of_lt (by omega)]; simp
  have ha : (UInt256.ofNat c).toNat = ix D c 10 := by rw [hi, lit_toNat _ (by omega)]
  have hc' : UInt256.ofNat (10 * 2 ^ 32 + c) = UInt256.lor (UInt256.ofNat (10 * 2 ^ 32)) (UInt256.ofNat c) := by
    apply u256_ext
    rw [u_lor, lit_toNat _ (by omega), lit_toNat _ (by norm_num), lit_toNat _ (by omega),
      or_add (n := 32) (by norm_num) (by omega)]
  refine wb32_congr (fun j _ => ?_) (adrw h c 10 hc le_rfl ha)
  rw [hc'] at hw
  rcases hw with rfl | rfl <;> simp only [wbyte_lor] <;> ac_rfl

/-! ### The memory -/

/-- The memory of a level hash, as the summaries write it. -/
abbrev levM (w q slot v : UInt256) (cd m : ByteArray) : ByteArray :=
  w.toByteArray.write 0 (cd.write q.toNat (v.toByteArray.write 0 m slot.toNat 32)
    (UInt256.sub (UInt256.ofNat 104) slot).toNat (UInt256.ofNat 20).toNat) (UInt256.ofNat 10).toNat 32

/-- The memory of a leaf hash. -/
abbrev leafM (w q : UInt256) (cd m : ByteArray) : ByteArray :=
  (uInt256OfByteArray (cd.readBytes q.toNat 32)).toByteArray.write 0
    (w.toByteArray.write 0 m (UInt256.ofNat 10).toNat 32) (UInt256.ofNat 42).toNat 32

theorem P_of_word {m : ByteArray} {w : UInt256} {L : Bytes} (hP : P.length = 20) (h0 : memHas m 0 (P.take 10))
    (hw : wb32 w (P.drop 10 ++ L)) : memHas (w.toByteArray.write 0 m (UInt256.ofNat 10).toNat 32) 0 P := by
  have : memHas (w.toByteArray.write 0 m 10 32) 0 (P ++ L) :=
    memHas_P_adrs hP (memHas_wword_frame h0 _ _ (by left; simp [hP])) (memHas_wb32 hw _ _)
  exact (memHas_append.mp this).1

theorem lev_mem (h : FCtx cd P sigF tree leaf D B K A) {c z : ℕ} (hc : c < 17) (hz : z ≤ 9) {v w q slot : UInt256}
    {m : ByteArray} (i : Inv P A sigF tree leaf D c z v m) (hq : q.toNat = 344 + 220 * c + 20 * (z + 1))
    (hs : slot = if ix D c z % 2 = 0 then UInt256.ofNat 42 else UInt256.ofNat 62)
    (hw : wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf (z + 1) (ix D c (z + 1)))) :
    Inv P A sigF tree leaf D c (z + 1)
      (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 82) (levM w q slot v cd m)) (levM w q slot v cd m) := by
  have hx : (UInt256.ofNat (c * 1024 + fs D c)).toNat = c * 1024 + fs D c :=
    lit_toNat _ (by have := fs_lt D c; omega)
  have hp : (UInt256.ofNat (344 + 220 * c)).toNat = 344 + 220 * c := lit_toNat _ (by omega)
  have hsl : slot = fpos z (UInt256.ofNat (c * 1024 + fs D c)) := by
    rw [fpos_eq z (by omega), hx, fbit c _ z (fs_lt D c) (by omega), hs, ix_bit D c z hz]
  have hqq : (UInt256.ofNat (344 + 220 * c) + UInt256.ofNat (20 * (z + 1))).toNat = q.toNat := by
    rw [uadd_toNat, hp, lit_toNat _ (by omega), hq, Nat.mod_eq_of_lt (by unfold UInt256.size; omega)]
  have hP := h.hP; have hsz := h.hsz
  have e : levM w q slot v cd m = w.toByteArray.write 0
      (fput z (UInt256.ofNat (c * 1024 + fs D c)) (UInt256.ofNat (344 + 220 * c)) cd m v) (UInt256.ofNat 10).toNat 32 := by
    unfold fput cput; rw [hqq, ← hsl]
  rw [show ix D c (z + 1) = c * 2 ^ (9 - z) + fs D c / 2 ^ (z + 1) by
    unfold ix; rw [show 10 - (z + 1) = 9 - z by omega]] at hw
  obtain ⟨h0', hv', hf⟩ := fhash (cd := cd) (p := UInt256.ofNat (344 + 220 * c)) (x0 := UInt256.ofNat (c * 1024 + fs D c))
    hP (fop_len h c hc) (by rw [hp]; exact fop_mem h c hc) (by rw [hp]; omega) (by rw [hp]; omega) hx (fs_lt D c) z hz
    (memHas_take i.h0 10) i.hv hw
  rw [← e] at h0' hv' hf
  refine ⟨?_, hv', memHas_congr (fun j hj _ => hf j (by omega)) i.hb⟩
  have := P_of_word (m := levM w q slot v cd m) hP h0' hw
  refine memHas_congr (fun j _ hj => ?_) this
  simp only [levM, show (UInt256.ofNat 10).toNat = 10 from rfl]
  rw [mb_wword, mb_wword, mb_wword]
  split_ifs <;> rfl

theorem leaf_mem (h : FCtx cd P sigF tree leaf D B K A) {c : ℕ} (hc : c < 17) {w q : UInt256}
    {m : ByteArray} (h0 : memHas m 0 P) (hb : memHas m 128 (fbuf P A sigF tree leaf D c))
    (hq : q.toNat = 344 + 220 * c) (hw : wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf 0 (ix D c 0))) :
    Inv P A sigF tree leaf D c 0
      (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 62) (leafM w q cd m)) (leafM w q cd m) := by
  have hP := h.hP
  have hol := fop_len h c hc
  have hcdl : wrep (uInt256OfByteArray (cd.readBytes q.toNat 32)) ((fop sigF c).take 20) :=
    wrep_cdl (by simp [hol]) (by rw [hq]; exact memHas_take (fop_mem h c hc) 20)
  have e10 : (UInt256.ofNat 10).toNat = 10 := rfl
  have e42 : (UInt256.ofNat 42).toNat = 42 := rfl
  have hL : memHas (leafM w q cd m) 0 (P ++ adrs 0 tree FORS_TREE leaf 0 (ix D c 0) ++ (fop sigF c).take 20) := by
    unfold leafM
    rw [e10, e42, memHas_append]
    have hsize : (P ++ adrs 0 tree FORS_TREE leaf 0 (ix D c 0)).length = 42 := by simp [hP, adrs_length]
    rw [hsize]
    refine ⟨memHas_wword_frame ?_ _ _ (by left; omega), memHas_wword hcdl _ _⟩
    exact memHas_P_adrs hP (memHas_wword_frame (memHas_take h0 10) _ _ (by left; simp [hP]))
      (memHas_wb32 hw _ _)
  refine ⟨?_, ?_, ?_⟩
  · rw [List.append_assoc] at hL; exact (memHas_append.mp hL).1
  · have := kec_wrep (a := ⟨0⟩) (n := UInt256.ofNat 62) hL (by simp [hP, adrs_length, hol]; rfl)
    simp only [fval, Pure.forsNodeP, Pure.thP, show Spec.A - 0 = 10 - 0 from rfl, show Spec.N = 20 from rfl]
    simpa only [ix, Nat.pow_zero, Nat.div_one] using this
  · refine memHas_congr (fun j hj _ => ?_) hb
    unfold leafM
    rw [e10, e42, mb_wword_out _ _ _ _ (by omega), mb_wword_out _ _ _ _ (by omega)]

/-- Storing root `c` after the others. -/
theorem store_mem (h : FCtx cd P sigF tree leaf D B K A) {c n : ℕ} (hc : c < 17) (hn : n = 170 + 20 * c) {v : UInt256}
    {m : ByteArray} (i : Inv P A sigF tree leaf D c 10 v m) :
    memHas (v.toByteArray.write 0 m (UInt256.ofNat n).toNat 32) 0 P ∧
      memHas (v.toByteArray.write 0 m (UInt256.ofNat n).toNat 32) 128 (fbuf P A sigF tree leaf D (c + 1)) := by
  subst hn
  have hP := h.hP
  have hl : (fbuf P A sigF tree leaf D c).length = 42 + 20 * c := by
    unfold fbuf
    rw [List.length_append, List.length_append, hP, h.hA, flat_length h.hl c (by omega)]
  rw [lit_toNat _ (by omega)]
  refine ⟨memHas_wword_frame i.h0 _ _ (by left; omega), ?_⟩
  have e : fbuf P A sigF tree leaf D (c + 1) = fbuf P A sigF tree leaf D c ++ mroot P tree leaf D.toNat sigF c := by
    unfold fbuf; rw [flatMap_range_succ, ← List.append_assoc]
  rw [e, memHas_append, hl, show 128 + (42 + 20 * c) = 170 + 20 * c by ring]
  exact ⟨memHas_wword_frame i.hb _ _ (by left; omega), memHas_wword (inv_root h hc i) _ _⟩

/-! ### The steps of the run -/

variable {code : ByteArray} {ee : ExecutionEnv} {g : Sat256} {s0 : State} {pc : UInt256}
  {rdata : ByteArray} {σ : AccountMap} {C : ℕ} {rest : List UInt256}

theorem lev_step (h : FCtx cd P sigF tree leaf D B K A) (c z : ℕ) (hc : c < 17) (hz : z ≤ 9) {v w q slot : UInt256}
    {m : ByteArray} (i : Inv P A sigF tree leaf D c z v m)
    (r : RP fork code ee g s0 pc (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 82) (levM w q slot v cd m) :: rest)
      (levM w q slot v cd m) rdata σ C)
    (hq : q.toNat = 344 + 220 * c + 20 * (z + 1))
    (hs : slot = if ix D c z % 2 = 0 then UInt256.ofNat 42 else UInt256.ofNat 62)
    (hw : wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf (z + 1) (ix D c (z + 1)))) :
    ∃ v' m', RP fork code ee g s0 pc (v' :: rest) m' rdata σ C ∧
      Inv P A sigF tree leaf D c (z + 1) v' m' :=
  ⟨_, _, r, lev_mem h hc hz i hq hs hw⟩

theorem leaf_step (h : FCtx cd P sigF tree leaf D B K A) (c : ℕ) (hc : c < 17) {w q : UInt256}
    {m : ByteArray} (hm : memHas m 0 P ∧ memHas m 128 (fbuf P A sigF tree leaf D c))
    (r : RP fork code ee g s0 pc (keccakWord (⟨0⟩ : UInt256) (UInt256.ofNat 62) (leafM w q cd m) :: rest)
      (leafM w q cd m) rdata σ C)
    (hq : q.toNat = 344 + 220 * c)
    (hw : wb32 w (P.drop 10 ++ adrs 0 tree FORS_TREE leaf 0 (ix D c 0))) :
    ∃ v' m', RP fork code ee g s0 pc (v' :: rest) m' rdata σ C ∧
      Inv P A sigF tree leaf D c 0 v' m' :=
  ⟨_, _, r, leaf_mem h hc hm.1 hm.2 hq hw⟩

end

end FeSphincs
